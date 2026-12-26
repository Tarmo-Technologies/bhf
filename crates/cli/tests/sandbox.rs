// SPDX-License-Identifier: Apache-2.0

//! What `--sandbox` promises of `bhf fuzz`: the harness runs in the sandbox that
//! was asked for or not at all, and a campaign finds in one what it finds
//! outside of it.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

mod support;
use support::build_driver_harness;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

const HARNESS: &str = "H-1";

fn bhf_fuzz(work: &Path, sandbox: &[&str], more: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bhf"));
    command
        .arg("fuzz")
        .arg(work)
        .args(["--harness", HARNESS, "--rng-seed", "1"])
        .args(sandbox)
        .args(more)
        .env_remove("BHF_ZYGOTE")
        .env_remove("TMPDIR");
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn summary(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).unwrap()
}

/// An executable script `name` in `dir`.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A target that leaves `started` beside the harness when it runs.
const LEAVES_A_MARK: &str = "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n\
     #include <unistd.h>\n\
     int bhf_run_one(const uint8_t *data, size_t size) {\n\
       (void)data; (void)size;\n\
       close(open(STARTED, O_CREAT | O_WRONLY, 0600));\n\
       return 0;\n\
     }\n";

/// A work dir with a harness that leaves a mark when it runs, and that mark.
fn marking_harness(name: &str) -> Option<(TestDir, PathBuf)> {
    let work = TestDir::new(name);
    let started = work.join("started");
    let target = LEAVES_A_MARK.replace("STARTED", &format!("{:?}", started.display().to_string()));
    build_driver_harness(&work, HARNESS, &target).then_some((work, started))
}

/// A sandbox that is given by its name is looked up on PATH, as a shell would,
/// and starts the harness.
#[test]
fn a_sandbox_is_found_by_its_name() {
    let Some((work, started)) = marking_harness("sandbox-by-name") else {
        return;
    };
    let tools = TestDir::new("sandbox-tools");
    let run = "printf '%s\\n' \"$*\" >> \"$0.log\"\n\
               while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
    let path = std::env::join_paths([&*tools, Path::new("/usr/bin")]).unwrap();
    for (sandbox, tool) in [("firejail", "firejail"), ("bubblewrap", "bwrap")] {
        let stand_in = script(&tools, tool, run);
        let output = bhf_fuzz(
            &work,
            &["--sandbox", sandbox, "--sandbox-strict"],
            &["--iterations", "5", "--no-saved-corpus"],
        )
        .env("PATH", &path)
        .output()
        .unwrap();
        let summary = summary(&output);
        assert_eq!(summary["sandbox"]["mode"], sandbox);
        assert_eq!(
            summary["sandbox"]["tool"],
            *stand_in.display().to_string(),
            "{summary}"
        );
        let calls = fs::read_to_string(tools.join(format!("{tool}.log"))).unwrap();
        let harness = work.join("harnesses").join(HARNESS).join("main");
        assert!(
            calls.contains(&harness.display().to_string()),
            "{sandbox} did not start the harness: {calls}"
        );
        assert!(started.exists());
    }
}

/// A sandbox that has to be there and does not work ends the run before the
/// harness is started, with the reason; so it does a campaign, before its first
/// worker.
#[test]
fn a_sandbox_that_has_to_be_there_and_does_not_work_is_an_error() {
    let Some((work, started)) = marking_harness("sandbox-required") else {
        return;
    };
    let (nothing, broken) = (TestDir::new("no-tools"), TestDir::new("broken-tools"));
    for tool in ["bwrap", "firejail"] {
        script(&broken, tool, "echo \"$0: no user namespaces\" >&2\nexit 1");
    }
    let missing = "is not installed";
    let refused = "no user namespaces";
    for (sandbox, tools, why) in [
        (&["--sandbox", "firejail"][..], &nothing, missing),
        (&["--sandbox", "bubblewrap"], &nothing, missing),
        (&["--sandbox-strict"], &nothing, missing),
        (&["--sandbox", "firejail"], &broken, refused),
        (&["--sandbox", "bubblewrap"], &broken, refused),
        (&["--sandbox-strict"], &broken, refused),
    ] {
        for workers in ["1", "2"] {
            let output = bhf_fuzz(&work, sandbox, &["--iterations", "5", "--workers", workers])
                .env("PATH", &**tools)
                .output()
                .unwrap();
            let stderr = stderr(&output);
            assert_eq!(output.status.code(), Some(3), "{sandbox:?}: {stderr}");
            assert!(stderr.contains(why), "{sandbox:?}: {stderr}");
            assert!(stderr.contains("--sandbox none"), "{sandbox:?}: {stderr}");
            assert!(!started.exists(), "{sandbox:?} ran the harness");
        }
    }
}

/// Without a sandbox that works, `auto` runs the harness as it is, says that
/// once with the reasons, and records it.
#[test]
fn auto_goes_without_a_sandbox_and_says_so_once() {
    let Some((work, started)) = marking_harness("sandbox-auto") else {
        return;
    };
    let tools = TestDir::new("auto-tools");
    script(
        &tools,
        "bwrap",
        "echo 'bwrap: no user namespaces' >&2\nexit 1",
    );
    let output = bhf_fuzz(&work, &[], &["--iterations", "5"])
        .env("PATH", &*tools)
        .output()
        .unwrap();
    let mode = &summary(&output)["sandbox"]["mode"];
    assert_eq!(mode, "none");
    assert!(started.exists());
    let stderr = stderr(&output);
    let said: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("without a sandbox"))
        .collect();
    assert_eq!(said.len(), 1, "{stderr}");
    assert!(said[0].contains("no user namespaces"), "{stderr}");
    assert!(said[0].contains("firejail is not installed"), "{stderr}");
}

/// What runs a sandbox's program and nothing else, after `first`.
fn stand_in(dir: &Path, name: &str, first: &str) -> PathBuf {
    let run = "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
    script(dir, name, &format!("{first}\n{run}"))
}

/// bhf starts itself in a sandbox to make single runs there. One in which it does
/// not start is none that works, and is not recorded as the harness's.
#[test]
fn auto_takes_no_sandbox_in_which_bhf_does_not_start() {
    let Some((work, started)) = marking_harness("sandbox-without-bhf") else {
        return;
    };
    let tools = TestDir::new("tools-without-bhf");
    let refuse = "for arg; do :; done\n\
                  case $arg in __*) echo 'bhf is not here' >&2; exit 1;; esac";
    stand_in(&tools, "firejail", refuse);
    let path = std::env::join_paths([&*tools, Path::new("/usr/bin")]).unwrap();
    let more = ["--no-fork-server", "--iterations", "5"];
    let output = bhf_fuzz(&work, &["--sandbox-tool", "firejail"], &more)
        .args(["--sandbox", "auto"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_eq!(summary(&output)["sandbox"]["mode"], "none");
    assert!(started.exists());
    let stderr = stderr(&output);
    assert!(stderr.contains("bhf is not here"), "{stderr}");
    let output = bhf_fuzz(&work, &["--sandbox", "firejail"], &more)
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
}

/// The sandbox of the single runs is there for all of them, also when the thread
/// is gone that needed it first: a slow input is run again in the background, and
/// then once more beside nothing else.
#[test]
fn a_single_run_does_not_lose_its_sandbox() {
    let work = TestDir::new("kept-sandbox");
    let target = "#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n\
         #include <unistd.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size >= 4 && memcmp(data, \"SLOW\", 4) == 0) usleep(150000);\n\
           return 0;\n\
         }\n";
    if !build_driver_harness(&work, HARNESS, target) {
        return;
    }
    let tools = TestDir::new("plain-tools");
    let tool = stand_in(&tools, "bwrap", "");
    for round in 0..4 {
        let output = bhf_fuzz(
            &work,
            &["--sandbox", "bubblewrap", "--sandbox-tool"],
            &[tool.to_str().unwrap()],
        )
        .args(["--seed-input", "SLOW", "--seed-input", "okay"])
        .args(["--iterations", "4", "--deadline", "100ms"])
        .arg("--no-saved-corpus")
        .env("BHF_ZYGOTE", "0")
        .output()
        .unwrap();
        let summary = summary(&output);
        let findings = summary["findings"].as_array().unwrap();
        assert!(!findings.is_empty(), "round {round}: {summary:#}");
        fs::remove_dir_all(work.join("results")).unwrap();
    }
}

/// The target runs beside the process that says how its run ended, as the same
/// user, and cannot say it for that.
#[test]
fn a_target_does_not_speak_for_its_sandbox() {
    let work = TestDir::new("forged-answer");
    let told = work.join("told");
    let target = "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n\
         #include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           const char *lie = \"{\\\"Ran\\\":{\\\"status\\\":0,\\\"took\\\":{\\\"secs\\\":0,\"\n\
             \"\\\"nanos\\\":0},\\\"stderr\\\":70368744177664}}\\n\";\n\
           char path[64];\n\
           if (size != 4 || memcmp(data, \"TELL\", 4) != 0) return 0;\n\
           snprintf(path, sizeof path, \"/proc/%d/fd/1\", (int)getppid());\n\
           int parent = open(path, O_WRONLY);\n\
           if (parent >= 0 && write(parent, lie, strlen(lie)) > 0)\n\
             close(open(TOLD, O_CREAT | O_WRONLY, 0600));\n\
           return 0;\n\
         }\n"
    .replace("TOLD", &format!("{:?}", told.display().to_string()));
    if !build_driver_harness(&work, HARNESS, &target) {
        return;
    }
    let tools = TestDir::new("beside-the-target");
    let tool = stand_in(&tools, "firejail", "");
    let output = bhf_fuzz(
        &work,
        &["--sandbox", "firejail", "--sandbox-tool"],
        &[tool.to_str().unwrap()],
    )
    .args(["--no-fork-server", "--iterations", "5"])
    .args(["--seed-input", "TELL"])
    .output()
    .unwrap();
    assert_eq!(summary(&output)["findings"], serde_json::json!([]));
    assert!(
        !told.exists(),
        "the target wrote to the stdout of its parent"
    );
}

/// The other engines start the harness themselves, without a sandbox: one that
/// has to be there is refused with them.
#[test]
fn another_engine_refuses_a_sandbox_it_does_not_use() {
    let work = TestDir::new("sandbox-engines");
    for engine in ["afl++", "libfuzzer", "honggfuzz"] {
        for sandbox in [&["--sandbox", "firejail"][..], &["--sandbox-strict"]] {
            let output = bhf_fuzz(&work, sandbox, &["--engine", engine, "--iterations", "1"])
                .output()
                .unwrap();
            let stderr = stderr(&output);
            assert_eq!(output.status.code(), Some(2), "{stderr}");
            assert!(
                stderr.contains(&sandbox.join(" ")) && stderr.contains(engine),
                "{stderr}"
            );
        }
    }
}

/// Set to `1` where both sandboxes work, so that a test of one fails there in
/// place of skipping.
const SANDBOXES_REQUIRED: &str = "BHF_OSSFUZZ_SANDBOX";

/// Whether the sandbox of that name can start a program here.
fn works(sandbox: &str) -> bool {
    let (tool, options): (_, &[&str]) = match sandbox {
        "firejail" => ("firejail", &["--quiet", "--net=none"]),
        _ => ("bwrap", &["--unshare-net", "--ro-bind", "/", "/"]),
    };
    let works = Command::new(tool)
        .args(options)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success());
    let required = std::env::var_os(SANDBOXES_REQUIRED).is_some_and(|value| value == "1");
    assert!(works || !required, "{sandbox} does not work here");
    if !works {
        eprintln!("skipping: {sandbox} does not work here");
    }
    works
}

/// Each seed has a function of its own. `files` crashes when the target can use
/// the working directory for its files, and `TMPDIR` where it has one; `escape`
/// leaves a file outside of the work dir where it can, and in `/tmp`.
const TARGET: &str = r#"
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* A namespace for processes has a first one of its own. */
static void name_the_first_process(void) {
  char name[32];
  int from = open("/proc/1/comm", O_RDONLY);
  int to = open("first_processes", O_CREAT | O_APPEND | O_WRONLY, 0600);
  ssize_t length = read(from, name, sizeof name);
  if (length <= 0 || write(to, name, (size_t)length) != length) abort();
  close(from);
  close(to);
}

static int is(const uint8_t *data, size_t size, const char *name) {
  return size == strlen(name) && memcmp(data, name, size) == 0;
}

static int keeps_a_file(const char *path) {
  char back[4] = {0};
  int file = open(path, O_CREAT | O_RDWR, 0600);
  int kept = file >= 0 && write(file, "kept", 4) == 4 &&
             lseek(file, 0, SEEK_SET) == 0 && read(file, back, 4) == 4;
  if (file >= 0) close(file);
  return kept;
}

__attribute__((noinline)) static char *allocated(size_t size) {
  char *memory = malloc(size);
  memory[0] = 1;
  return memory;
}

__attribute__((noinline)) static void overflow(size_t size) {
  char *volatile memory = allocated(1);
  memory[size] = 1;
  free(memory);
}

__attribute__((noinline)) static void after_free(void) {
  char *volatile memory = allocated(8);
  free(memory);
  memory[0] = 1;
}

__attribute__((noinline)) static void use_memory(size_t size) {
  mmap(0, size, PROT_READ | PROT_WRITE,
       MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
  for (;;) pause();
}

int bhf_run_one(const uint8_t *data, size_t size) {
  name_the_first_process();
  if (is(data, size, "overflow")) overflow(size);
  if (is(data, size, "memory")) use_memory((size_t)256 << 20);
  if (is(data, size, "leak")) {
    char *volatile memory = allocated(size);
    memory = 0;
    (void)memory;
  }
  if (is(data, size, "hang"))
    for (;;) pause();
  if (is(data, size, "files")) {
    char path[4096];
    const char *dir = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/of_the_target", dir ? dir : ".");
    if (keeps_a_file(path) && keeps_a_file("in_the_working_directory")) after_free();
  }
  if (is(data, size, "escape")) {
    close(open(OUTSIDE, O_CREAT | O_WRONLY, 0600));
    close(open("/tmp/" IN_TMP, O_CREAT | O_WRONLY, 0600));
  }
  return 0;
}
"#;

const SEEDS: [&str; 7] = [
    "overflow",
    "memory",
    "leak",
    "hang",
    "files",
    "escape",
    "none of these",
];

/// What a campaign showed.
#[derive(Debug, PartialEq)]
struct Campaign {
    /// The input of each finding, its rule and the functions on its stack.
    findings: BTreeMap<String, (String, Vec<String>)>,
    edges: u64,
    /// The files the target left in its working directory.
    left: BTreeSet<String>,
}

/// Where its harness ran.
struct Place {
    /// The first processes that the harness saw.
    first: BTreeSet<String>,
    /// Which of the files outside of the work dir it made.
    made: BTreeSet<String>,
}

fn names_in(dir: &Path) -> BTreeSet<String> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// A campaign on [`TARGET`] in a new work dir in `parent`. What the target made
/// outside of that is removed.
fn campaign(parent: &Path, sandbox: &str, more: &[&str]) -> Option<(Campaign, Place)> {
    fs::create_dir_all(parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("bhf-sandboxed-")
        .tempdir_in(parent)
        .unwrap();
    let work = root.path().join("work");
    let outside = root.path().join("outside");
    let in_tmp = root.path().file_name().unwrap().to_string_lossy() + ".escaped";
    let target = TARGET
        .replace("OUTSIDE", &format!("{:?}", outside.display().to_string()))
        .replace("IN_TMP", &format!("{in_tmp:?}"));
    if !build_driver_harness(&work, HARNESS, &target) {
        return None;
    }
    let seeds = SEEDS.iter().flat_map(|seed| ["--seed-input", *seed]);
    let output = bhf_fuzz(
        &work,
        &["--sandbox", sandbox],
        &["--iterations", "60", "--timeout", "2s"],
    )
    .args(["--rss-limit-mb", "200"])
    .args(seeds)
    .args(more)
    .output()
    .unwrap();
    let summary = summary(&output);
    assert_eq!(summary["sandbox"]["mode"], sandbox, "{}", stderr(&output));
    let findings = names_in(&work.join("results/findings"));
    let findings = findings.iter().filter_map(|id| {
        let dir = work.join("results/findings").join(id);
        let record = fs::read(dir.join("finding.json")).ok()?;
        let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
        let input = fs::read(dir.join("testcase.bin")).unwrap();
        let stack = record["exception"]["stack"]
            .as_array()
            .into_iter()
            .flatten();
        let functions = stack.filter_map(|frame| Some(frame["function"].as_str()?.to_owned()));
        let rule = record["rule_id"].as_str()?.to_owned();
        let input = String::from_utf8_lossy(&input).into_owned();
        Some((input, (rule, functions.collect())))
    });
    let scratch = work.join("fuzz_scratch");
    let campaign = Campaign {
        findings: findings.collect(),
        edges: summary["coverage"]["edges"].as_u64().unwrap(),
        left: names_in(&scratch),
    };
    let first = fs::read_to_string(scratch.join("first_processes")).unwrap();
    let in_tmp = Path::new("/tmp").join(in_tmp.into_owned());
    let made = [("outside", outside), ("/tmp", in_tmp)]
        .into_iter()
        .filter(|(_, file)| fs::remove_file(file).is_ok());
    let place = Place {
        first: first.lines().map(str::to_owned).collect(),
        made: made.map(|(name, _)| name.to_owned()).collect(),
    };
    Some((campaign, place))
}

/// Compare a campaign in each sandbox that works here with one outside of any:
/// it reaches and finds the same, since the harness writes its coverage maps and
/// its temporary files, and a crash, a leak, a hang with its stack and the use of
/// too much memory are what they are. Every run of the harness is in the
/// sandbox, and in bubblewrap it writes nowhere else.
fn compare_with_one_outside(parent: &Path, more: &[&str]) {
    let Some((outside, place)) = campaign(parent, "none", more) else {
        return;
    };
    let found: Vec<&str> = outside.findings.keys().map(String::as_str).collect();
    let mut expected = vec!["files", "hang", "leak", "memory", "overflow"];
    // A process of its own is not asked for its leaks.
    expected.retain(|seed| *seed != "leak" || !more.contains(&"--no-fork-server"));
    assert_eq!(found, expected, "{outside:#?}");
    let hanging = &outside.findings["hang"].1;
    assert!(hanging.iter().any(|f| f == "bhf_run_one"), "{hanging:?}");
    assert!(outside.edges > 0);
    assert_eq!(place.made.len(), 2, "{:?}", place.made);
    for (sandbox, tool) in [("firejail", "firejail"), ("bubblewrap", "bwrap")] {
        if !works(sandbox) {
            continue;
        }
        let (inside, place) = campaign(parent, sandbox, more).unwrap();
        assert_eq!(inside, outside, "{sandbox} in {}", parent.display());
        assert_eq!(place.first, BTreeSet::from([tool.to_owned()]), "{sandbox}");
        if sandbox == "bubblewrap" {
            assert_eq!(place.made, BTreeSet::new());
        }
    }
}

#[test]
fn a_campaign_in_a_sandbox_finds_what_one_outside_of_it_does() {
    compare_with_one_outside(&std::env::temp_dir(), &[]);
}

/// `/tmp` is empty in bubblewrap, but for a project that is in it.
#[test]
fn a_campaign_in_a_sandbox_is_the_same_outside_of_tmp() {
    compare_with_one_outside(Path::new(env!("CARGO_TARGET_TMPDIR")), &[]);
}

/// A run that takes a process of its own has the sandbox of the fork server.
#[test]
fn a_run_in_a_process_of_its_own_is_in_the_sandbox_too() {
    compare_with_one_outside(&std::env::temp_dir(), &["--no-fork-server"]);
}

/// A sandbox that takes long to start is started a few times, not for each run,
/// and no run is late because of it.
#[test]
fn the_start_of_a_sandbox_is_in_no_runs_time() {
    let work = TestDir::new("slow-sandbox");
    let runs = work.join("runs");
    let target = "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n\
         #include <stdlib.h>\n#include <unistd.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           (void)data; (void)size;\n\
           int runs = open(RUNS, O_CREAT | O_APPEND | O_WRONLY, 0600);\n\
           if (write(runs, getenv(\"IN_THE_SANDBOX\") ? \"in\\n\" : \"no\\n\", 3) != 3) abort();\n\
           return close(runs);\n\
         }\n"
    .replace("RUNS", &format!("{:?}", runs.display().to_string()));
    if !build_driver_harness(&work, HARNESS, &target) {
        return;
    }
    check_runs_in_a_slow_sandbox(&work, &runs, &["--deadline", "1s"]);
}

/// So it is for a harness that reads its input from stdin and writes a log of
/// events, as one of an Ada target does.
#[test]
fn the_start_of_a_sandbox_is_in_no_run_from_stdin() {
    let work = TestDir::new("slow-sandbox-stdin");
    let runs = work.join("runs");
    let dir = work.join("harnesses").join(HARNESS);
    fs::create_dir_all(&dir).unwrap();
    let run = format!(
        "cat > /dev/null\n[ -n \"$BHF_EVENTS_PATH\" ] || exit 1\n\
         [ -n \"$IN_THE_SANDBOX\" ] && echo in >> '{0}' || echo no >> '{0}'",
        runs.display()
    );
    script(&dir, "main", &run);
    check_runs_in_a_slow_sandbox(&work, &runs, &["--timeout", "1s"]);
}

/// Run the harness 40 times in a sandbox that takes two seconds to start, and
/// check that no run was late for that, and where the runs were.
fn check_runs_in_a_slow_sandbox(work: &Path, runs: &Path, limit: &[&str]) {
    let tools = TestDir::new("slow-tools");
    let first = "echo start >> \"$0.log\"\nsleep 2\nexport IN_THE_SANDBOX=1";
    let slow = stand_in(&tools, "firejail", first);
    let output = bhf_fuzz(
        work,
        &["--sandbox", "firejail", "--sandbox-tool"],
        &[slow.to_str().unwrap()],
    )
    .args(["--no-fork-server", "--iterations", "40"])
    .args(limit)
    .output()
    .unwrap();
    let summary = summary(&output);
    assert_eq!(summary["findings"], serde_json::json!([]), "{summary:#}");
    assert!(summary["hangs"].is_null(), "{summary:#}");
    check_runs(runs, &tools);
}

/// Check that there were 40 runs, by what the harness wrote to `runs`, all of
/// them in the sandbox of `tools`, and that this was started a few times only.
fn check_runs(runs: &Path, tools: &Path) {
    let runs = fs::read_to_string(runs).unwrap();
    assert!(runs.lines().all(|run| run == "in"), "{runs}");
    let starts = fs::read_to_string(tools.join("firejail.log")).unwrap();
    let (runs, starts) = (runs.lines().count(), starts.lines().count());
    assert!(runs >= 40 && starts <= 6, "{runs} runs, {starts} starts");
}

/// The process that holds a lock on `file`.
fn holder(file: &Path) -> Option<i32> {
    use std::os::unix::fs::MetadataExt;
    let inode = fs::metadata(file).ok()?.ino().to_string();
    let locks = fs::read_to_string("/proc/locks").unwrap();
    locks.lines().find_map(|lock| {
        let words: Vec<&str> = lock.split_whitespace().collect();
        let of_file = words.get(5)?.rsplit(':').next() == Some(inode.as_str());
        of_file.then(|| words[4].parse().ok())?
    })
}

/// Wait at most half a minute until `is` gives something.
fn wait_for<T>(mut is: impl FnMut() -> Option<T>) -> Option<T> {
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        if let Some(it) = is() {
            return Some(it);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// A harness that does not come back from an input ends when bhf is killed, in a
/// sandbox as well: a forked one, and one that was started for its inputs.
#[test]
fn a_harness_that_hangs_ends_with_bhf() {
    let work = TestDir::new("killed-bhf");
    // In its working directory, the one that it can write to in bubblewrap.
    let held = work.join("fuzz_scratch/held");
    let target = "#include <fcntl.h>\n#include <stddef.h>\n#include <stdint.h>\n\
         #include <sys/file.h>\n#include <unistd.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {\n\
           if (size != 4 || data[0] != 'h') return 0;\n\
           flock(open(\"held\", O_CREAT | O_RDWR, 0600), LOCK_EX);\n\
           for (;;) pause();\n\
         }\n";
    if !build_driver_harness(&work, HARNESS, target) {
        return;
    }
    for sandbox in ["none", "firejail", "bubblewrap"] {
        if sandbox != "none" && !works(sandbox) {
            continue;
        }
        for zygote in ["1", "0"] {
            let mut bhf = bhf_fuzz(
                &work,
                &["--sandbox", sandbox],
                &["--iterations", "20", "--timeout", "60s"],
            )
            .args(["--seed-input", "hang", "--no-saved-corpus"])
            .env("BHF_ZYGOTE", zygote)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
            let harness = wait_for(|| holder(&held));
            bhf.kill().unwrap();
            bhf.wait().unwrap();
            let harness = harness.unwrap_or_else(|| panic!("{sandbox}: the target did not hang"));
            let ended = wait_for(|| holder(&held).is_none().then_some(()));
            // SAFETY: the process of this test that still has the lock.
            unsafe { libc::kill(harness, if ended.is_some() { 0 } else { libc::SIGKILL }) };
            assert!(
                ended.is_some(),
                "{sandbox}, BHF_ZYGOTE={zygote}: it runs on"
            );
        }
    }
}
