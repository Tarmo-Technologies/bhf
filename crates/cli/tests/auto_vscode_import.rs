// SPDX-License-Identifier: Apache-2.0
//! The compile settings of a VS Code workspace reach the harness build. The
//! library has no build description but `.vscode`: its header lies in a
//! directory with an unusual name, includes another one that only a `/**`
//! entry leads to, and stops the compile (`#error`) unless a macro has one of
//! two values, which two configurations define differently. The import must
//! apply the directories and exactly the configuration of this system, so that
//! the harness builds with nothing made up and finds the planted overflow.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod support;

/// The name of this system's configuration.
const CONFIGURATION: &str = if cfg!(windows) {
    "Win32"
} else if cfg!(target_os = "macos") {
    "Mac"
} else {
    "Linux"
};

fn have_toolchain() -> bool {
    ["clang", "make"]
        .iter()
        .all(|tool| support::require_tool(which::which(tool).is_ok(), tool))
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Every file below `dir` with its content.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        if entry.file_type().unwrap().is_dir() {
            files.extend(snapshot(&entry.path()));
        } else {
            files.push((entry.path(), std::fs::read(entry.path()).unwrap()));
        }
    }
    files.sort();
    files
}

/// A copy of a fixture, so that no run writes into the repository.
struct Workspace {
    temp: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        Self::copy_of("vscode_workspace")
    }

    fn copy_of(fixture: &str) -> Self {
        let workspace = Self::empty();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        copy_tree(&fixtures.join(fixture), &workspace.tree());
        workspace
    }

    fn empty() -> Self {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("tree")).unwrap();
        Self { temp }
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.tree().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn tree(&self) -> PathBuf {
        self.temp.path().join("tree")
    }

    fn work(&self) -> PathBuf {
        self.temp.path().join("work")
    }

    fn auto(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bhf"))
            .arg("auto")
            .arg(self.tree())
            .arg("--work-dir")
            .arg(self.work())
            .args(["--languages", "c", "--no-discovery-cache"])
            .args(extra)
            .output()
            .expect("spawn bhf auto")
    }

    /// List the targets and return the messages, and whether the run succeeded.
    fn list(&self, extra: &[&str]) -> (String, bool) {
        let output = self.auto(&[&["--list-targets"], extra].concat());
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (stderr, output.status.success())
    }

    /// Fuzz `read_frame` and return the messages, the run report, and the
    /// harness Makefile.
    fn fuzz(&self, extra: &[&str]) -> (String, serde_json::Value, String) {
        let mut args = vec![
            "--jobs",
            "1",
            "--max-targets",
            "1",
            "--target",
            "read_frame",
        ];
        args.extend(["--per-target-time", "8"]);
        args.extend(extra);
        let output = self.auto(&args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let report = std::fs::read(self.work().join("auto/run.json"))
            .unwrap_or_else(|error| panic!("no run.json ({error}):\n{stderr}"));
        let run: serde_json::Value = serde_json::from_slice(&report).unwrap();
        let makefile = run["targets"][0]["harness_id"]
            .as_str()
            .and_then(|id| {
                let harness = self.work().join("harnesses").join(id);
                std::fs::read_to_string(harness.join("Makefile")).ok()
            })
            .unwrap_or_default();
        (stderr, run, makefile)
    }
}

/// The value of a variable of the harness Makefile.
fn variable<'m>(makefile: &'m str, name: &str) -> &'m str {
    makefile
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_default()
}

#[test]
fn a_vscode_workspace_is_built_with_its_settings() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let workspace = Workspace::new();
    let before = snapshot(&workspace.tree());
    let (stderr, run, makefile) = workspace.fuzz(&[]);
    assert!(
        stderr.contains(&format!(
            "read 3 entries from .vscode/c_cpp_properties.json (configuration {CONFIGURATION})"
        )),
        "the import names the file and configuration it read:\n{stderr}"
    );
    assert_eq!(run["summary"]["built_and_fuzzed"], 1, "{stderr}");
    let flags = variable(&makefile, "COMPILE_DB_FLAGS");
    for expected in ["-DFRAME_PROFILE=3", "wire/defs", "wire/profiles/v3"] {
        assert!(flags.contains(expected), "missing {expected}: {flags}");
    }
    assert!(
        !flags.contains("FRAME_PROFILE=7"),
        "one configuration: {flags}"
    );
    let target = &run["targets"][0];
    assert!(
        target.get("build_fidelity").is_none(),
        "nothing was made up for the build: {target}"
    );
    let index =
        std::fs::read_to_string(workspace.work().join("results/INDEX.md")).unwrap_or_default();
    assert!(
        index.contains("Heap-based Buffer Overflow in read\\_frame"),
        "the planted overflow is found:\n{index}\n{stderr}"
    );
    assert_eq!(snapshot(&workspace.tree()), before, "the tree is only read");
}

/// Nothing but the settings makes that library compile: both directories are
/// found by the names of the headers, but no macro is made up that an `#error`
/// asks for.
#[test]
fn the_library_does_not_compile_without_its_settings() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let (stderr, run, _) = Workspace::new().fuzz(&["--no-vscode-import"]);
    let outcome = &run["targets"][0]["outcome"];
    assert_eq!(outcome["outcome"], "failed_build", "{stderr}");
    let error = &outcome["last_errors"][0]["kind"];
    assert_eq!(error, "config_guard_error", "{outcome}");
}

/// A C++ library in the language of now, with the settings that the editor and
/// its users write: an older standard, a macro as after `#define`, options of
/// another toolchain. The harness builds with bhf's standard and the macros, and
/// `make` in its directory, which reports tell a reader to run, links it.
#[test]
fn a_cpp_library_is_built_with_the_settings_of_an_older_standard() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let workspace = Workspace::empty();
    let settings = serde_json::json!({"configurations": [{
        "name": CONFIGURATION,
        "includePath": ["${workspaceFolder}/include"],
        "defines": ["FRAME_LIMIT 64"],
        "cppStandard": "gnu++17",
        "compilerPath": "/usr/bin/gcc",
        "compilerArgs": ["--sysroot", "/", "-DFRAME_STEP=2"],
    }]});
    workspace.write(".vscode/c_cpp_properties.json", &settings.to_string());
    workspace.write(
        "include/frame.hpp",
        "#include <cstddef>\n#include <cstdint>\n\
         template <typename T> concept Byte = sizeof(T) == 1;\n\
         template <Byte T> int first(const T *data) { return data[0]; }\n\
         int read_frame(const uint8_t *data, size_t size);\n",
    );
    workspace.write(
        "src/frame.cpp",
        "#include \"frame.hpp\"\n\
         #if FRAME_LIMIT != 64 || FRAME_STEP != 2\n#error \"not the build of the project\"\n#endif\n\
         int read_frame(const uint8_t *data, size_t size) {\n\
         \x20   return size > FRAME_STEP && size < FRAME_LIMIT ? first(data) : 0;\n}\n",
    );
    let (stderr, run, makefile) = workspace.fuzz(&["--languages", "cpp"]);
    assert_eq!(run["summary"]["built_and_fuzzed"], 1, "{stderr}");
    let flags = variable(&makefile, "COMPILE_DB_FLAGS");
    for expected in ["-DFRAME_LIMIT=64", "-DFRAME_STEP=2", "include"] {
        assert!(flags.contains(expected), "missing {expected}: {flags}");
    }
    let harness = run["targets"][0]["harness_id"].as_str().unwrap();
    let make = Command::new("make")
        .args(["-B", "main"])
        .current_dir(workspace.work().join("harnesses").join(harness))
        .env_remove("CC")
        .env_remove("CXX")
        .output()
        .expect("spawn make");
    let log = String::from_utf8_lossy(&make.stderr);
    assert!(make.status.success(), "{log}");
}

/// The settings of a compiler that has keywords of its own, which are nothing
/// but in the way of any other: no target is lost that builds without them. The
/// report of one that builds neither way is that of the build with them.
#[test]
fn settings_that_break_a_build_cost_no_target() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let workspace = Workspace::empty();
    let settings = r#"{"C_Cpp.default.defines": ["data=", "code="]}"#;
    workspace.write(".vscode/settings.json", settings);
    let function = |name: &str| {
        format!(
            "int {name}(const unsigned char *data, unsigned long size) {{\n\
             \x20   return size > 1 ? data[1] : 0;\n}}\n"
        )
    };
    let frame = [function("read_frame"), function("read_tail")].concat();
    workspace.write("src/frame.c", &frame);
    let broken = format!("#error \"never\"\n{}", function("read_never"));
    workspace.write("src/broken.c", &broken);
    let output = workspace.auto(&["--jobs", "1", "--per-target-time", "2"]);
    let stderr = String::from_utf8_lossy(&output.stderr).replace('\\', "/");
    let report = std::fs::read(workspace.work().join("auto/run.json")).expect("run.json");
    let run: serde_json::Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(run["summary"]["built_and_fuzzed"], 2, "{stderr}");
    assert_eq!(run["summary"]["failed_build"], 1, "{stderr}");
    let note = "src/frame.c is built without the settings of VS Code";
    assert_eq!(stderr.matches(note).count(), 1, "{stderr}");
    assert!(!stderr.contains("src/broken.c is built"), "{stderr}");
    for target in run["targets"].as_array().unwrap() {
        let harness = target["harness_id"].as_str().unwrap();
        let harness = workspace.work().join("harnesses").join(harness);
        let makefile = std::fs::read_to_string(harness.join("Makefile")).unwrap();
        let has_settings = variable(&makefile, "COMPILE_DB_FLAGS").contains("-Ddata=");
        let is_broken = target["outcome"]["outcome"] == "failed_build";
        assert_eq!(has_settings, is_broken, "{target}\n{makefile}");
    }
}

/// The same library, described by the task that compiles it and nothing else.
/// The task names the sources of two directories, takes a macro and an include
/// directory from a response file, and on Windows starts `cl`.
#[test]
fn a_task_describes_the_build_of_the_sources_it_names() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let workspace = Workspace::new();
    let tree = workspace.tree();
    std::fs::remove_file(tree.join(".vscode/c_cpp_properties.json")).unwrap();
    std::fs::create_dir(tree.join("sums")).unwrap();
    std::fs::rename(tree.join("src/checksum.c"), tree.join("sums/checksum.c")).unwrap();
    std::fs::write(
        tree.join("wire/gcc.rsp"),
        "-DFRAME_PROFILE=3\n-I wire/profiles/v3\n",
    )
    .unwrap();
    std::fs::write(
        tree.join("wire/cl.rsp"),
        "/DFRAME_PROFILE=3\r\n/I wire\\profiles\\v3\r\n",
    )
    .unwrap();
    std::fs::write(
        tree.join(".vscode/tasks.json"),
        r#"{
            "version": "2.0.0",
            "tasks": [{
                "type": "cppbuild",
                "label": "build frames",
                "command": "gcc",
                "args": ["-c", "-I${workspaceFolder}/wire/defs", "@wire/gcc.rsp",
                         "src/*.c", "${workspaceFolder}/sums/checksum.c"],
                "windows": {
                    "command": "cl.exe",
                    "args": ["/c", "/nologo", "/I", "${workspaceFolder}\\wire\\defs", "@wire\\cl.rsp",
                             "src\\*.c", "${workspaceFolder}\\sums\\checksum.c"]
                },
                "group": {"kind": "build", "isDefault": true}, // Ctrl+Shift+B
            }],
        }"#,
    )
    .unwrap();
    let (stderr, run, makefile) = workspace.fuzz(&[]);
    assert!(
        stderr.contains("read 2 entries from .vscode/tasks.json (task build frames)"),
        "{stderr}"
    );
    assert_eq!(run["summary"]["built_and_fuzzed"], 1, "{stderr}");
    let flags = variable(&makefile, "COMPILE_DB_FLAGS");
    for expected in ["-DFRAME_PROFILE=3", "wire/defs", "wire/profiles/v3"] {
        assert!(flags.contains(expected), "missing {expected}: {flags}");
    }
    let target = &run["targets"][0];
    assert!(
        target.get("build_fidelity").is_none(),
        "nothing was made up for the build, `frame_checksum` included: {target}"
    );
}

/// The project has a build of its own, which knows the macro. It keeps its
/// value, and the settings add the directories, which bhf does not read from a
/// `CMakeLists.txt` for a C source.
#[test]
fn the_settings_add_to_a_cmake_build_what_its_reading_leaves_out() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let workspace = Workspace::new();
    workspace.write(
        "CMakeLists.txt",
        "cmake_minimum_required(VERSION 3.16)\nproject(frames C)\n\
         add_library(frames STATIC src/frame.c src/checksum.c)\n\
         target_include_directories(frames PRIVATE wire/defs wire/profiles/v3)\n\
         target_compile_definitions(frames PRIVATE FRAME_PROFILE=7)\n",
    );
    let (stderr, run, makefile) = workspace.fuzz(&[]);
    let read = format!(
        "read 3 entries from .vscode/c_cpp_properties.json (configuration {CONFIGURATION}) \
         to add to CMakeLists.txt"
    );
    assert!(stderr.contains(&read), "{stderr}");
    assert_eq!(run["summary"]["built_and_fuzzed"], 1, "{stderr}");
    let flags = variable(&makefile, "COMPILE_DB_FLAGS");
    for expected in ["-DFRAME_PROFILE=7", "wire/defs", "wire/profiles/v3"] {
        assert!(flags.contains(expected), "missing {expected}: {flags}");
    }
    assert!(!flags.contains("FRAME_PROFILE=3"), "{flags}");
}

#[test]
fn a_configuration_is_chosen_by_name_and_the_import_can_be_turned_off() {
    let workspace = Workspace::new();
    let (stderr, _) = workspace.list(&["--vscode-config", "Embedded"]);
    assert!(stderr.contains("(configuration Embedded)"), "{stderr}");
    let (stderr, succeeded) = workspace.list(&["--no-vscode-import"]);
    assert!(succeeded && !stderr.contains(".vscode"), "{stderr}");
    let (stderr, succeeded) = workspace.list(&["--vscode-config", "embedded"]);
    assert!(!succeeded, "{stderr}");
    assert!(
        stderr.contains("(found: Embedded, Linux, Mac, Win32)"),
        "{stderr}"
    );
    // A setting that `bhf auto` refuses, and no build that failed.
    let refused = workspace.auto(&["--vscode-config", "embedded"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("(found: Embedded"), "{stderr}");
}

/// A Visual Studio solution, and a compile database, are the build itself: the
/// settings of the editor have nothing to say of the sources they have. Here
/// that leaves a source the solution excludes, and in each tree a header that
/// only another header includes.
#[test]
fn the_real_build_goes_before_the_settings() {
    let workspace = Workspace::copy_of("windows/vs_solution");
    let settings = r#"{"C_Cpp.default.defines": ["WIDGET_MODE=9"]}"#;
    workspace.write(".vscode/settings.json", settings);
    let (stderr, _) = workspace.list(&[]);
    assert!(stderr.contains("read 2 ClCompile entries"), "{stderr}");
    let added = "read 1 entry from .vscode/settings.json";
    assert_eq!(stderr.matches(added).count(), 2, "{stderr}");
    assert!(!stderr.contains("read 3"), "{stderr}");
    let (stderr, _) = workspace.list(&["--no-msbuild-import"]);
    let read = "read 4 entries from .vscode/settings.json";
    assert!(stderr.contains(read), "{stderr}");

    let workspace = Workspace::new();
    let row = |file: &str| {
        serde_json::json!({
            "directory": workspace.tree(), "file": file,
            "arguments": ["cc", "-DFRAME_PROFILE=7", "-Iwire/defs", "-Iwire/profiles/v3", "-c", file]
        })
    };
    let rows = serde_json::json!([row("src/frame.c"), row("src/checksum.c")]);
    workspace.write("build/compile_commands.json", &rows.to_string());
    let (stderr, _) = workspace.list(&[]);
    let read = format!(
        "read 1 entry from .vscode/c_cpp_properties.json (configuration {CONFIGURATION}) \
         to add to build/compile_commands.json"
    );
    assert!(stderr.contains(&read), "{stderr}");
}

/// A tree with a source whose functions are each compiled under one condition,
/// and the files of the editor.
struct Gated {
    temp: tempfile::TempDir,
}

impl Gated {
    /// A function `parse_NAME` for each `(NAME, condition)`.
    fn new(source: &str, gates: &[(&str, &str)]) -> Self {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("tree/.vscode")).unwrap();
        let functions = gates.iter().map(|(name, condition)| {
            format!(
                "#if {condition}\nint parse_{name}(const char *text, int size) \
                 {{ return size > 1 ? text[1] : 0; }}\n#endif\n"
            )
        });
        let functions: String = functions.collect();
        std::fs::write(temp.path().join("tree").join(source), functions).unwrap();
        Self { temp }
    }

    fn configure(&self, file: &str, text: &str) {
        let editor = self.temp.path().join("tree/.vscode");
        std::fs::write(editor.join(file), text).unwrap();
    }

    /// The NAMEs of the targets of one more run in the same work directory.
    fn targets(&self, extra: &[&str]) -> Vec<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
            .arg("auto")
            .arg(self.temp.path().join("tree"))
            .arg("--work-dir")
            .arg(self.temp.path().join("work"))
            .args(["--languages", "c,cpp", "--list-targets"])
            .args(extra)
            .output()
            .expect("spawn bhf auto");
        let listing = String::from_utf8_lossy(&output.stdout).into_owned();
        let words = listing.split_whitespace();
        let mut names: Vec<String> = words
            .filter_map(|word| Some(word.strip_prefix("parse_")?.to_owned()))
            .collect();
        names.sort();
        names
    }
}

/// The macros of a compile command decide which branches of a source are
/// compiled, and so do those the compiler defines by itself. A run after an
/// edit of the task, or in another language standard, must not reuse the
/// targets of the run before it.
#[test]
fn an_edit_of_a_task_changes_the_targets_of_the_next_run() {
    if !have_toolchain() {
        eprintln!("skipping: clang/make not on PATH");
        return;
    }
    let tree = Gated::new(
        "parse.cpp",
        &[
            ("one", "defined(WITH_one)"),
            ("two", "defined(WITH_two)"),
            ("cxx", "defined(__cplusplus)"),
            ("cxx20", "__cplusplus >= 202002L"),
            ("old", "__cplusplus < 202002L"),
        ],
    );
    let task = |define: &str| {
        let args = format!(r#"["-DWITH_{define}", "-c", "parse.cpp"]"#);
        let task = format!(r#"{{"type": "cppbuild", "command": "clang++", "args": {args}}}"#);
        tree.configure("tasks.json", &format!(r#"{{"tasks": [{task}]}}"#));
    };
    task("one");
    assert_eq!(tree.targets(&[]), ["cxx", "cxx20", "one"]);
    task("two");
    assert_eq!(tree.targets(&[]), ["cxx", "cxx20", "two"]);
    let in_cxx17 = tree.targets(&["--cxx-std", "c++17"]);
    assert_eq!(in_cxx17, ["cxx", "old", "two"]);
}

/// The settings of the editor name some macros of a source, and headers or a
/// build bhf does not know may define others: a function under one of those is
/// a target with the settings as it is without them.
#[test]
fn the_settings_of_the_editor_hide_no_function() {
    let tree = Gated::new(
        "parse.c",
        &[
            ("one", "defined(WITH_one)"),
            ("two", "defined(WITH_two)"),
            ("jpeg", "ENABLE_JPEG"),
            ("ipv6", "defined(AF_INET6)"),
            ("release", "!defined(_DEBUG)"),
        ],
    );
    let all = ["ipv6", "jpeg", "one", "release", "two"];
    assert_eq!(tree.targets(&[]), all);
    // What the C/C++ extension writes into a new configuration for Windows.
    let new = r#"{"C_Cpp.default.defines": ["_DEBUG", "UNICODE", "_UNICODE", "WITH_one"]}"#;
    tree.configure("settings.json", new);
    assert_eq!(tree.targets(&[]), all);
    // Nor does the task for the file that is open, which is not the project's.
    let task = r#"{"type": "cppbuild", "command": "clang", "args": ["-DWITH_two", "${file}"]}"#;
    tree.configure("tasks.json", &format!(r#"{{"tasks": [{task}]}}"#));
    assert_eq!(tree.targets(&[]), all);
}
