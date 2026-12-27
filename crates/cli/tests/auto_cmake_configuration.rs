// SPDX-License-Identifier: Apache-2.0
//! A CMake project is built the way its developers configure it: with the
//! variables of its configure preset, or of the editor's settings. Its
//! `CMakeLists.txt` and its source both stop without them, so they must reach
//! the harness when the file is only read, and every configure of the project
//! when its build is run (`--probe-build`). A preset that asks for something
//! this host does not have must not cost the project its build.

use std::path::{Path, PathBuf};
use std::process::Command;

mod support;

fn have(tools: &[&str]) -> bool {
    let mut tools = tools.iter();
    let has_all = tools.all(|tool| support::require_tool(which::which(tool).is_ok(), tool));
    if !has_all {
        eprintln!("skipping: clang, make or cmake is not on PATH");
    }
    has_all
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// Write a library whose longest block is `limit` until its cache variable
/// says otherwise.
fn write_project(dir: &Path, limit: &str) {
    let cmake = format!(
        "cmake_minimum_required(VERSION 3.16)\n\
         project(codec C)\n\
         set(CODEC_LIMIT \"{limit}\" CACHE STRING \"The longest block\")\n\
         option(CODEC_UNIT \"Use the unit of the board\" OFF)\n\
         if(CODEC_UNIT)\n  find_package(NoSuchBoard REQUIRED)\nendif()\n\
         if(NOT CODEC_LIMIT)\n  message(FATAL_ERROR \"choose a preset\")\nendif()\n\
         add_library(codec STATIC codec.c)\n\
         target_compile_definitions(codec PRIVATE CODEC_LIMIT=${{CODEC_LIMIT}})\n"
    );
    write(&dir.join("CMakeLists.txt"), &cmake);
    write(
        &dir.join("codec.c"),
        "#include <stddef.h>\n\
         #ifndef CODEC_LIMIT\n#error \"CODEC_LIMIT is not set\"\n#endif\n\
         int read_block(const unsigned char *data, size_t size) {\n\
             int sum = 0;\n\
             for (size_t i = 0; i < size && i < CODEC_LIMIT; i++) sum += data[i];\n\
             return sum;\n\
         }\n",
    );
}

/// What a run that fuzzes `read_block` for a second leaves.
struct Run {
    temp: tempfile::TempDir,
    log: String,
    fuzzed: serde_json::Value,
    makefile: String,
}

impl Run {
    /// Run `bhf auto` on the tree that `fill` writes.
    fn new(fill: impl FnOnce(&Path), extra: &[&str]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let (tree, work) = (temp.path().join("tree"), temp.path().join("work"));
        fill(&tree);
        let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
            .arg("auto")
            .arg(&tree)
            .arg("--work-dir")
            .arg(&work)
            .args(["--languages", "c", "--jobs", "1"])
            // A busy machine checks no new input within a second, and without one
            // there is no line coverage to build for.
            .args(["--per-target-time", "5"])
            .args(["--target", "read_block"])
            .args(extra)
            .output()
            .expect("spawn bhf auto");
        let log = [output.stdout, output.stderr].concat();
        let log = String::from_utf8_lossy(&log).into_owned();
        let report = std::fs::read(work.join("auto/run.json"))
            .unwrap_or_else(|error| panic!("no run.json ({error}):\n{log}"));
        let run: serde_json::Value = serde_json::from_slice(&report).unwrap();
        let id = run["targets"][0]["harness_id"].as_str().unwrap_or_default();
        let makefile = work.join("harnesses").join(id).join("Makefile");
        Self {
            makefile: std::fs::read_to_string(makefile).unwrap_or_default(),
            fuzzed: run["summary"]["built_and_fuzzed"].clone(),
            temp,
            log,
        }
    }

    /// The compile database of the build bhf ran in the directory `name`.
    fn database(&self, name: &str) -> String {
        self.built(name, "compile_commands.json")
    }

    /// A file of the build bhf ran in the directory `name`.
    fn built(&self, name: &str, file: &str) -> String {
        let probe: PathBuf = support::probe_dir_in(&self.temp.path().join("work"));
        let file = probe.with_file_name(name).join(file);
        std::fs::read_to_string(&file)
            .unwrap_or_else(|error| panic!("{}: {error}\n{}", file.display(), self.log))
    }
}

/// The base cannot be used itself, and the next one is for another system.
const PRESETS: &str = r#"{
    "version": 3,
    "configurePresets": [
        {"name": "base", "hidden": true, "environment": {"LONGEST": "16"},
         "cacheVariables": {"CODEC_LIMIT": "$env{LONGEST}"}},
        {"name": "board", "inherits": "base",
         "cacheVariables": {"CODEC_LIMIT": "7", "CMAKE_SYSTEM_NAME": "Generic"}},
        {"name": "host", "inherits": "base"}
    ]
}"#;

#[test]
fn a_cmake_project_is_read_with_the_variables_of_its_preset() {
    if !have(&["clang", "make"]) {
        return;
    }
    let fill = |tree: &Path| {
        write_project(tree, "");
        write(&tree.join("CMakePresets.json"), PRESETS);
    };
    let run = Run::new(fill, &[]);
    let read = "read 2 CMake variables from CMakePresets.json (preset host)";
    assert!(run.log.contains(read), "{}", run.log);
    assert_eq!(run.fuzzed, 1, "{}", run.log);
    assert!(
        run.makefile.contains("-DCODEC_LIMIT=16"),
        "{}",
        run.makefile
    );
}

/// The builds of a project that bhf runs: the one to fuzz and the one to measure
/// the line coverage of. A harness on Windows compiles the sources of a library
/// itself, for the coverage too, and does not link the `.lib` of either.
const BUILDS: &[&str] = if cfg!(windows) {
    &[".bhf-build"]
} else {
    &[".bhf-build", ".bhf-build-cov"]
};

/// The settings also say which of two projects is the one to build.
#[test]
fn a_cmake_build_is_run_with_the_variables_of_the_editor() {
    if !have(&["clang", "make", "cmake"]) {
        return;
    }
    let fill = |tree: &Path| {
        write_project(&tree.join("codec"), "");
        write(
            &tree.join("board/CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.16)\nproject(board C)\n",
        );
        write(
            &tree.join(".vscode/settings.json"),
            r#"{
                "cmake.sourceDirectory": "${workspaceFolder}/codec",
                "cmake.configureSettings": {"CODEC_LIMIT": 16}, // as on the board
            }"#,
        );
    };
    let run = Run::new(fill, &["--probe-build"]);
    assert_eq!(run.fuzzed, 1, "{}", run.log);
    assert!(
        run.makefile.contains("-DCODEC_LIMIT=16"),
        "{}",
        run.makefile
    );
    for build in BUILDS {
        let database = run.database(build);
        assert!(
            database.contains("-DCODEC_LIMIT=16"),
            "{build}: {database}\n{}",
            run.log
        );
    }
}

/// A step of the build reads the environment of the preset, which is one for a
/// release. An assertion that fails is a finding all the same, so the build
/// type must not take it out of what is fuzzed.
#[test]
fn a_cmake_build_has_the_environment_of_its_preset_and_its_assertions() {
    if !have(&["clang", "make", "cmake"]) {
        return;
    }
    let fill = |tree: &Path| {
        write_project(tree, "8");
        let project = std::fs::read_to_string(tree.join("CMakeLists.txt")).unwrap();
        let step = "add_custom_command(OUTPUT unit.h\n\
                    COMMAND ${CMAKE_COMMAND} -P ${CMAKE_SOURCE_DIR}/unit.cmake)\n\
                    target_sources(codec PRIVATE ${CMAKE_BINARY_DIR}/unit.h)\n";
        write(&tree.join("CMakeLists.txt"), &(project + step));
        let script =
            "if(NOT DEFINED ENV{UNIT_SIZE})\n  message(FATAL_ERROR \"no size\")\nendif()\n\
                      file(WRITE unit.h \"unit of $ENV{UNIT_SIZE}\")\n";
        write(&tree.join("unit.cmake"), script);
        let presets = r#"{"version": 3, "configurePresets": [{"name": "release",
            "environment": {"UNIT_SIZE": "32"},
            "cacheVariables": {"CMAKE_BUILD_TYPE": "Release"}}]}"#;
        write(&tree.join("CMakePresets.json"), presets);
    };
    let run = Run::new(fill, &["--probe-build"]);
    assert_eq!(run.fuzzed, 1, "{}", run.log);
    assert!(!run.makefile.contains("NDEBUG"), "{}", run.makefile);
    for build in BUILDS {
        assert_eq!(run.built(build, "unit.h"), "unit of 32");
        let database = run.database(build);
        assert!(!database.contains("NDEBUG"), "{build}: {database}");
    }
}

#[test]
fn a_preset_that_does_not_configure_here_is_given_up() {
    if !have(&["clang", "make", "cmake"]) {
        return;
    }
    let fill = |tree: &Path| {
        write_project(tree, "8");
        let presets = r#"{"version": 3, "configurePresets": [{"name": "unit",
            "cacheVariables": {"CODEC_LIMIT": "16", "CODEC_UNIT": true}}]}"#;
        write(&tree.join("CMakePresets.json"), presets);
    };
    let run = Run::new(fill, &["--probe-build"]);
    let note = "does not configure here with the variables of CMakePresets.json (preset unit)";
    assert!(run.log.contains(note), "{}", run.log);
    assert_eq!(run.fuzzed, 1, "{}", run.log);
    assert!(run.makefile.contains("-DCODEC_LIMIT=8"), "{}", run.makefile);
}
