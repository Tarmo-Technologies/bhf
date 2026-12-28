// SPDX-License-Identifier: Apache-2.0

//! A target whose source has a `main` of its own, or is named like the
//! harness's driver (`main.c`, `main.cpp`), or both. The harness includes such
//! a source whole; each test builds the harness and runs it into the target.

#![cfg(unix)]

use std::fs;
use std::process::Command;

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Generate the harness for `target` in `file` (with `headers` beside it),
/// build it with its Makefile and run it on `RC` plus text. The project prints
/// `reached` where the target runs.
#[track_caller]
fn harness_reaches_its_target(
    tag: &str,
    file: &str,
    source: &str,
    headers: &[(&str, &str)],
    target: &str,
    kind: &str,
) {
    if !support::require_tool(
        support::cpp_stdlib_toolchain_available("clang++"),
        "clang and clang++",
    ) {
        eprintln!("skipping: clang or clang++ unavailable");
        return;
    }
    let dir = TestDir::new(&format!("own-main-{tag}"));
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join(file), source).unwrap();
    for (name, text) in headers {
        fs::write(src.join(name), text).unwrap();
    }
    let out = dir.join("out");
    let generated = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(["generate-harness", "--target", target, "--kind", kind])
        .args(["--id", "H-REACH", "--output"])
        .arg(&out)
        .arg(src.join(file))
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{file} {target}: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let harness = out.join("H-REACH");
    let built = Command::new("make")
        .arg("main")
        .current_dir(&harness)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{file} {target} does not build:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let input = dir.join("input");
    fs::write(&input, b"RC some text that is long enough to decode from").unwrap();
    let ran = Command::new(harness.join("main"))
        .arg(&input)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(
        ran.status.success() && stderr.contains("reached"),
        "{file} {target} is not reached ({}):\n{stderr}",
        ran.status
    );
}

const TOOL_MAIN: &str = "int main(int argc, char **argv) {\n\
     \t(void)argc; (void)argv;\n\
     \treturn score((const unsigned char *)\"x\", 1) < 0;\n\
     }\n";

/// A `score` function (`linkage` before it), with or without a `main`.
fn scorer(linkage: &str, main: bool) -> String {
    format!(
        "#include <stddef.h>\n#include <stdio.h>\n\
         {linkage}int score(const unsigned char *data, size_t len) {{\n\
         \tint total = 0;\n\
         \tfor (size_t i = 0; i < len; i++) total += data[i];\n\
         \tfputs(\"reached\\n\", stderr);\n\
         \treturn total;\n\
         }}\n{}",
        if main { TOOL_MAIN } else { "" }
    )
}

/// `#include "main.c"` in a harness's own `main.c` names the harness, not the
/// project's file.
#[test]
fn a_c_source_named_like_the_driver_is_fuzzed() {
    for (tag, linkage, main) in [
        ("c-static-main", "static ", true),
        ("c-static-only", "static ", false),
        ("c-public-main", "", true),
        ("c-public-only", "", false),
    ] {
        let source = scorer(linkage, main);
        harness_reaches_its_target(tag, "main.c", &source, &[], "score", "direct");
    }
}

/// Two `main`s collide in C++ too, whatever the file is called.
#[test]
fn a_function_beside_a_cpp_main_is_fuzzed() {
    for (tag, file, linkage, main) in [
        ("cpp-static-main", "main.cpp", "static ", true),
        ("cpp-static-only", "main.cpp", "static ", false),
        ("cpp-public-main", "main.cpp", "", true),
        ("cpp-public-only", "main.cpp", "", false),
        ("cpp-static-cc", "main.cc", "static ", true),
        ("cpp-static-tool", "tool.cpp", "static ", true),
        ("cpp-public-tool", "tool.cpp", "", true),
    ] {
        let source = scorer(linkage, main);
        harness_reaches_its_target(tag, file, &source, &[], "score", "direct");
    }
}

const PARSER_BODY: &str = "    int parse(const std::string &text) {\n\
     \x20       std::fputs(\"reached\\n\", stderr);\n\
     \x20       return static_cast<int>(text.size());\n\
     \x20   }\n";

#[test]
fn a_method_beside_a_cpp_main_is_fuzzed() {
    let source = format!(
        "#include <cstdio>\n#include <string>\n\
         class Parser {{\npublic:\n    Parser() = default;\n{PARSER_BODY}}};\n\
         int main() {{\n    Parser parser;\n    return parser.parse(\"x\") < 0;\n}}\n"
    );
    for (tag, file) in [
        ("cpp-class-main", "main.cpp"),
        ("cpp-class-tool", "tool.cpp"),
    ] {
        harness_reaches_its_target(tag, file, &source, &[], "Parser::parse", "direct");
    }
}

/// `bhf auto` skips a class that no header declares, as one its harness cannot
/// see. A harness for a file with a `main` includes the file, so it can.
#[test]
fn auto_fuzzes_a_class_of_a_cpp_main_file_that_has_a_header() {
    if !support::require_tool(
        support::cpp_stdlib_toolchain_available("clang++"),
        "clang and clang++",
    ) {
        eprintln!("skipping: clang or clang++ unavailable");
        return;
    }
    let dir = TestDir::new("own-main-auto-class");
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("limits.h"), "#pragma once\n#define LIMIT 64\n").unwrap();
    fs::write(
        src.join("main.cpp"),
        "#include \"limits.h\"\n#include <string>\n\
         class Parser {\npublic:\n    Parser() = default;\n\
         \x20   int parse(const std::string &text) {\n\
         \x20       return text.size() > LIMIT ? -1 : static_cast<int>(text.size());\n\
         \x20   }\n};\n\
         int main() {\n    Parser parser;\n    return parser.parse(\"x\") < 0;\n}\n",
    )
    .unwrap();
    let work = dir.join("work");
    let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("auto")
        .arg(&src)
        .arg("--work-dir")
        .arg(&work)
        .args(["--per-target-time", "2", "--jobs", "1"])
        .output()
        .unwrap();
    let run = fs::read_to_string(work.join("auto/run.md")).unwrap_or_default();
    assert!(
        output.status.success() && run.contains("Parser::parse built+fuzzed"),
        "{run}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// With a header beside it the harness includes both, the header first.
#[test]
fn a_cpp_main_file_with_a_header_and_a_namespace_is_fuzzed() {
    let header = "#pragma once\n#include <string>\n\
         namespace tool {\nint parse(const std::string &text);\n\
         class Reader {\npublic:\n    Reader() = default;\n    int read(const std::string &text);\n};\n}\n";
    let source = "#include \"tool.h\"\n#include <cstdio>\n\
         namespace tool {\n\
         int parse(const std::string &text) {\n    std::fputs(\"reached\\n\", stderr);\n    return static_cast<int>(text.size());\n}\n\
         int Reader::read(const std::string &text) { return parse(text); }\n\
         }\n\
         int main() {\n    return tool::parse(\"x\") < 0;\n}\n";
    for (tag, file, target) in [
        ("cpp-header-main", "main.cpp", "parse"),
        ("cpp-header-tool", "tool.cpp", "parse"),
        ("cpp-header-method", "main.cpp", "Reader::read"),
    ] {
        let headers = [("tool.h", header)];
        harness_reaches_its_target(tag, file, source, &headers, target, "direct");
    }
}

/// A stateful API driven over one object, in a file with a `main`.
#[test]
fn a_sequence_beside_a_main_is_fuzzed() {
    let header = "#pragma once\n#include <stddef.h>\n\
         typedef struct { unsigned total; } counter;\n\
         void counter_init(counter *c);\n\
         int counter_feed(counter *c, const unsigned char *data, size_t len);\n\
         void counter_free(counter *c);\n";
    let c = "#include \"counter.h\"\n#include <stdio.h>\n#include <string.h>\n\
         void counter_init(counter *c) { memset(c, 0, sizeof *c); }\n\
         int counter_feed(counter *c, const unsigned char *data, size_t len) {\n\
         \tfor (size_t i = 0; i < len; i++) c->total += data[i];\n\
         \tfputs(\"reached\\n\", stderr);\n\
         \treturn (int)(c->total & 0xff);\n\
         }\n\
         void counter_free(counter *c) { c->total = 0; }\n\
         int main(void) {\n\
         \tcounter c;\n\tcounter_init(&c);\n\
         \tint fed = counter_feed(&c, (const unsigned char *)\"x\", 1);\n\
         \tcounter_free(&c);\n\treturn fed < 0;\n\
         }\n";
    for (tag, file, target) in [
        ("c-sequence-main", "main.c", "counter_feed"),
        ("c-sequence-tool", "tool.c", "counter_feed"),
    ] {
        let headers = [("counter.h", header)];
        harness_reaches_its_target(tag, file, c, &headers, target, "sequence");
    }
    let cpp = format!(
        "#include <cstdio>\n#include <string>\n\
         class Parser {{\npublic:\n    Parser() = default;\n\
         \x20   void set_limit(int limit) {{ limit_ = limit; }}\n{PARSER_BODY}\
         private:\n    int limit_ = 0;\n}};\n\
         int main() {{\n    Parser parser;\n    return parser.parse(\"x\") < 0;\n}}\n"
    );
    for (tag, file) in [
        ("cpp-sequence-main", "main.cpp"),
        ("cpp-sequence-tool", "tool.cpp"),
    ] {
        harness_reaches_its_target(tag, file, &cpp, &[], "Parser::parse", "sequence");
    }
}
