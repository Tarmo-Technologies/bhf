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

/// A copy of the workspace fixture, so that no run writes into the repository.
struct Workspace {
    temp: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/vscode_workspace");
        copy_tree(&fixture, &temp.path().join("tree"));
        Self { temp }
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
            "read 2 entries from .vscode/c_cpp_properties.json (configuration {CONFIGURATION})"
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

/// The macros of the settings decide which branches of a source are compiled,
/// so a run after an edit of the settings must not reuse the targets of the
/// run before it.
#[test]
fn an_edit_of_the_settings_changes_the_targets_of_the_next_run() {
    let temp = tempfile::tempdir().unwrap();
    let tree = temp.path().join("tree");
    std::fs::create_dir_all(tree.join(".vscode")).unwrap();
    let branches: String = ["ONE", "TWO", "THREE", "FOUR", "FIVE"]
        .iter()
        .map(|name| {
            format!(
                "#ifdef WITH_{name}\nint parse_{name}(const char *text, int size) \
                 {{ return size > 1 ? text[1] : 0; }}\n#endif\n"
            )
        })
        .collect();
    std::fs::write(tree.join("parse.c"), branches).unwrap();
    let targets = |define: &str| {
        let settings = format!(r#"{{"C_Cpp.default.defines": ["WITH_{define}"]}}"#);
        std::fs::write(tree.join(".vscode/settings.json"), settings).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_bhf"))
            .arg("auto")
            .arg(&tree)
            .arg("--work-dir")
            .arg(temp.path().join("work"))
            .args(["--languages", "c", "--list-targets"])
            .output()
            .expect("spawn bhf auto");
        let listing = String::from_utf8_lossy(&output.stdout).into_owned();
        let names = listing.split_whitespace();
        names
            .filter(|word| word.starts_with("parse_"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(targets("ONE"), ["parse_ONE"]);
    assert_eq!(targets("TWO"), ["parse_TWO"]);
}
