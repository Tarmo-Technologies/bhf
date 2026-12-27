// SPDX-License-Identifier: Apache-2.0

//! What a `bhf fuzz` that ends before its time leaves behind. The queue was
//! written when the pass ended, so a run stopped by Ctrl-C, or killed, lost
//! every input it had kept, and a multi-worker campaign its findings too,
//! while its workers went on running.

#![cfg(any(target_os = "linux", windows))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod support;
use support::{
    behind_a_hash, build_driver_harness, leave_unchecked, saved_queue as queue, PATH_TARGET,
};

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn start(work: &Path, id: &str, more: &[&str]) -> Child {
    start_with(work, id, more, |_| {})
}

fn start_with(work: &Path, id: &str, more: &[&str], set: impl FnOnce(&mut Command)) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bhf"));
    system::to_be_told(&mut command);
    set(&mut command);
    command
        .arg("fuzz")
        .arg(work)
        .args(["--harness", id, "--quiet", "--seed-input", "seed"])
        .args(["--time", "120s", "--sandbox", "none"])
        .args(more)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn has_path(queue: &[Vec<u8>]) -> bool {
    queue.iter().any(|input| input.starts_with(b"path"))
}

/// The inputs a run of harness `id` left in `work` for the next: the queue, and on
/// Windows, where to check an input takes a process start of a tenth of a second,
/// those it had no time to check.
fn left_for_the_next(work: &Path, id: &str) -> Vec<Vec<u8>> {
    let mut inputs = queue(work, id);
    if cfg!(windows) {
        let unchecked = fs::read_dir(work.join("corpus").join(id).join("unchecked"));
        let files = unchecked.into_iter().flatten().flatten();
        inputs.extend(files.map(|file| fs::read(file.path()).unwrap()));
    }
    inputs
}

fn findings(work: &Path) -> Vec<PathBuf> {
    fs::read_dir(work.join("results/findings"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("finding.json").is_file())
        .collect()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "not in 60 s: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "linux")]
mod system {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    pub fn to_be_told(_command: &mut Command) {}

    fn signal(child: &Child) {
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: signals a child this test owns and has not reaped.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    }

    /// As `timeout` does it, which signals its command and then the group it is in.
    pub fn tell_to_stop(child: &Child) {
        signal(child);
        std::thread::sleep(Duration::from_millis(5));
        signal(child);
    }

    pub fn ended_as_told(status: ExitStatus) -> bool {
        status.signal() == Some(libc::SIGINT)
    }

    /// The processes whose command line names `work`.
    pub fn processes_of(work: &Path) -> Vec<String> {
        let work = work.to_str().unwrap();
        fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
            .map(|line| String::from_utf8_lossy(&line).replace('\0', " "))
            .filter(|line| line.contains(work))
            .collect()
    }
}

/// Ctrl-C reaches every process of a console, so bhf gets one of its own here, and
/// this test, run again as a process in that one, presses the key.
#[cfg(windows)]
mod system {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::ExitStatus;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// Names the process in whose console to press Ctrl-C.
    const PRESS: &str = "BHF_FUZZ_STOP_TEST_PRESS";

    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> i32;
        fn AttachConsole(pid: u32) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    pub fn to_be_told(command: &mut Command) {
        // Who started this test may ignore Ctrl-C, which is handed down.
        // SAFETY: about this process alone.
        unsafe { SetConsoleCtrlHandler(None, 0) };
        command.creation_flags(CREATE_NO_WINDOW);
    }

    pub fn tell_to_stop(child: &Child) {
        let pressed = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "system::press", "--nocapture"])
            .env(PRESS, child.id().to_string())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(pressed.status.success(), "{pressed:?}");
    }

    /// Not a test of its own: what [`tell_to_stop`] runs.
    #[test]
    fn press() {
        let Ok(pid) = std::env::var(PRESS) else {
            return;
        };
        unsafe extern "system" fn ignore(_event: u32) -> i32 {
            1
        }
        // SAFETY: plain calls about this process's own console.
        unsafe {
            FreeConsole();
            assert_ne!(AttachConsole(pid.parse().unwrap()), 0);
            SetConsoleCtrlHandler(Some(ignore), 1);
            assert_ne!(GenerateConsoleCtrlEvent(0, 0), 0);
        }
        // The console tells its processes one after another, the newest first.
        std::thread::sleep(Duration::from_millis(500));
    }

    pub fn ended_as_told(status: ExitStatus) -> bool {
        // STATUS_CONTROL_C_EXIT
        status.code() == Some(0xC000_013A_u32 as i32)
    }

    /// The processes whose command line names `work`.
    pub fn processes_of(work: &Path) -> Vec<String> {
        let script = "Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID \
                      -and \"$($_.CommandLine)\".Contains($env:BHF_TEST_WORK) } \
                      | ForEach-Object { $_.CommandLine }";
        let listed = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .env("BHF_TEST_WORK", work)
            .output()
            .unwrap();
        assert!(listed.status.success(), "{listed:?}");
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        listed.lines().map(str::to_owned).collect()
    }
}
use system::{ended_as_told, processes_of, tell_to_stop};

/// Ctrl-C: the run ends within seconds of its two minutes, by the signal, and
/// leaves what one that ran to its end does: the queue, the finding, the
/// summary on stdout and in `fuzz_runs/`, and `results/`, which says the run is
/// partial.
#[test]
fn a_run_that_is_told_to_stop_saves_what_it_found() {
    let root = TestDir::new("fuzz-stop");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-STOP", PATH_TARGET) {
        return;
    }
    let child = start(&work, "H-STOP", &[]);
    wait_until("a finding", || !findings(&work).is_empty());
    let told = Instant::now();
    tell_to_stop(&child);
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(told.elapsed() < Duration::from_secs(9), "{stderr}");
    assert!(ended_as_told(output.status), "{}: {stderr}", output.status);
    assert!(stderr.contains("stopping"), "{stderr}");

    let left = left_for_the_next(&work, "H-STOP");
    assert!(has_path(&left), "{left:?}");
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["findings"].as_array().unwrap().len(), 1);
    let saved = queue(&work, "H-STOP");
    assert_eq!(summary["corpus_persisted"], saved.len(), "{saved:?}");
    assert!(work.join("fuzz_runs/H-STOP-latest.json").is_file());
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(work.join("results/manifest.json")).unwrap()).unwrap();
    let producer = &manifest["producers"][0];
    assert_eq!(producer["command"], "fuzz", "{manifest}");
    assert_eq!(producer["status"], "partial", "{manifest}");
    assert_eq!(processes_of(&work), Vec::<String>::new());
}

/// A target that hangs on an input that begins with `path`, for longer than bhf has to
/// stop, and says in the file `hangs` that it does.
fn hanging_target(hangs: &Path) -> String {
    let hangs = hangs.to_str().unwrap().replace('\\', "/");
    format!(
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             volatile int on = 1;\n\
             if (size < 4 || data[0] != 'p' || data[1] != 'a') return 0;\n\
             if (data[2] != 't' || data[3] != 'h') return 0;\n\
             FILE *log = fopen(\"{hangs}\", \"a\");\n\
             if (log) {{ fputc('h', log); fclose(log); }}\n\
             if (getenv(\"BHF_TRACE_ARGS\")) fputs(\"BHF_ARG {{}}\\n\", stderr);\n\
             while (on) {{}}\n\
             return 1;\n\
         }}\n"
    )
}

/// A run that is told to stop while an input hangs does not wait for `--timeout`: in a
/// process that is forked for the loop, in one that is started for it, and in one that
/// is started for the input alone.
#[test]
fn a_run_that_is_told_to_stop_while_an_input_hangs_saves_what_it_found() {
    for (name, more, forks) in [
        ("forked", &[][..], "1"),
        ("started", &[][..], "0"),
        ("alone", &["--no-fork-server"][..], "0"),
    ] {
        let root = TestDir::new(&format!("fuzz-stop-hang-{name}"));
        let work = root.join("work");
        let hangs = root.join("hangs.log");
        if !build_driver_harness(&work, "H-HANG", &hanging_target(&hangs)) {
            return;
        }
        let child = start_with(
            &work,
            "H-HANG",
            &[&["--timeout", "60s", "--seed-input", "path"], more].concat(),
            |c| {
                c.env("BHF_ZYGOTE", forks);
            },
        );
        wait_until("an input that hangs", || hangs.is_file());
        let told = Instant::now();
        tell_to_stop(&child);
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let took = told.elapsed();
        assert!(took < Duration::from_secs(9), "{name}: {took:?} {stderr}");
        assert!(ended_as_told(output.status), "{}: {stderr}", output.status);
        assert!(stderr.contains("stopping"), "{name}: {stderr}");
        let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(summary["hangs"].is_null(), "{name}: {summary:#}");
        assert!(work.join("fuzz_runs/H-HANG-latest.json").is_file());
        assert!(work.join("results/manifest.json").is_file());
        assert_eq!(processes_of(&work), Vec::<String>::new());
        if name != "forked" {
            continue;
        }
        // The input is left to the next run, which finds that it hangs.
        assert!(findings(&work).is_empty(), "{stderr}");
        let next = start(&work, "H-HANG", &["--timeout", "500ms"]);
        wait_until("a finding", || !findings(&work).is_empty());
        tell_to_stop(&next);
        assert!(ended_as_told(next.wait_with_output().unwrap().status));
    }
}

/// Nor does it wait for the runs that look further into an input that hung. Whether it
/// does hang is for the next run to see, also of a run that starts a process for each
/// input.
#[test]
fn a_run_that_is_told_to_stop_leaves_the_input_it_looks_into() {
    // How many runs of the input have begun by then: with a finding, its third is for
    // the arguments of the target.
    for (name, more, runs, found) in [
        ("confirmed", &["--timeout", "3s"][..], 2, false),
        (
            "alone",
            &["--timeout", "60s", "--no-fork-server"][..],
            1,
            false,
        ),
        ("traced", &["--timeout", "6s"][..], 3, true),
    ] {
        let root = TestDir::new(&format!("fuzz-stop-look-{name}"));
        let work = root.join("work");
        let hangs = root.join("hangs.log");
        if !build_driver_harness(&work, "H-LOOK", &hanging_target(&hangs)) {
            return;
        }
        let child = start(&work, "H-LOOK", &[more, &["--seed-input", "path"]].concat());
        wait_until("a look at an input that hangs", || {
            fs::read(&hangs).is_ok_and(|log| log.len() >= runs)
        });
        let told = Instant::now();
        tell_to_stop(&child);
        let output = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let took = told.elapsed();
        assert!(took < Duration::from_secs(9), "{name}: {took:?} {stderr}");
        assert!(stderr.contains("stopping"), "{name}: {stderr}");
        assert!(work.join("fuzz_runs/H-LOOK-latest.json").is_file());
        assert_eq!(
            findings(&work).len(),
            usize::from(found),
            "{name}: {stderr}"
        );
        let unchecked = fs::read_dir(work.join("corpus/H-LOOK/unchecked"));
        let mut left = unchecked.into_iter().flatten().flatten();
        let is_left = left.any(|file| fs::read(file.path()).unwrap() == b"path");
        assert_eq!(is_left, !found, "{name}: {stderr}");
    }
}

/// Ctrl-C in `bhf fuzz … 2>&1 | tee log` ends `tee` as well. What bhf has to say goes
/// nowhere then, and what it found is saved all the same.
#[test]
fn a_run_whose_output_nobody_reads_any_more_saves_what_it_found() {
    let root = TestDir::new("fuzz-stop-unread");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-UNREAD", PATH_TARGET) {
        return;
    }
    let mut child = start(&work, "H-UNREAD", &[]);
    wait_until("a finding", || !findings(&work).is_empty());
    drop((child.stdout.take(), child.stderr.take()));
    tell_to_stop(&child);
    let status = child.wait().unwrap();
    assert!(ended_as_told(status), "{status}");
    assert!(work.join("fuzz_runs/H-UNREAD-latest.json").is_file());
    assert!(work.join("results/manifest.json").is_file());
    assert!(has_path(&left_for_the_next(&work, "H-UNREAD")));
}

/// Nothing can be done when it is killed: the queue has what was found and checked
/// up to then, since each input is saved once it is.
#[test]
fn a_killed_run_leaves_the_inputs_it_had_checked() {
    let root = TestDir::new("fuzz-killed");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-KILLED", PATH_TARGET) {
        return;
    }
    let mut child = start(&work, "H-KILLED", &[]);
    wait_until("the queue while the run goes on", || {
        has_path(&queue(&work, "H-KILLED"))
    });
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("the harness's end", || processes_of(&work).is_empty());
    let saved = queue(&work, "H-KILLED");
    assert!(
        !saved.iter().any(|input| input.starts_with(b"path!")),
        "the input that crashes is a finding: {saved:?}"
    );
}

/// So is one that an earlier run had left unchecked, once this one has checked it
/// and seen what it reaches.
#[test]
fn a_killed_run_leaves_the_inputs_it_checked_for_an_earlier_one() {
    let root = TestDir::new("fuzz-killed-left");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-LEFT", &behind_a_hash(b"sesame!!")) {
        return;
    }
    leave_unchecked(&work, "H-LEFT", &[b"sesame!!x"]);
    let mut child = start(&work, "H-LEFT", &[]);
    wait_until("the queue while the run goes on", || {
        queue(&work, "H-LEFT").contains(&b"sesame!!x".to_vec())
    });
    assert_eq!(child.try_wait().unwrap(), None);
    child.kill().unwrap();
    child.wait().unwrap();
}

/// So does a campaign: its workers end, which a signal to it alone does not reach,
/// what they found is merged, and it ends as it was told.
#[test]
fn a_campaign_that_is_told_to_stop_merges_what_its_workers_found() {
    let root = TestDir::new("fuzz-stop-workers");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-MANY", PATH_TARGET) {
        return;
    }
    let child = start(&work, "H-MANY", &["--workers", "2"]);
    let workers = [0, 1].map(|n| work.join(format!("worker-H-MANY-{n}")));
    wait_until("a finding of each worker", || {
        workers.iter().all(|worker| !findings(worker).is_empty())
    });
    assert_eq!(findings(&work), Vec::<PathBuf>::new());
    let told = Instant::now();
    tell_to_stop(&child);
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(told.elapsed() < Duration::from_secs(20), "{stderr}");
    assert!(ended_as_told(output.status), "{}: {stderr}", output.status);

    assert_eq!(findings(&work).len(), 1, "{stderr}");
    assert!(has_path(&left_for_the_next(&work, "H-MANY")), "{stderr}");
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["workers_completed"], 2, "{summary}");
    assert_eq!(processes_of(&work), Vec::<String>::new());
}

/// Workers whose campaign is gone have nobody to work for: they stop, and what they
/// had checked is there for the next one. On Linux they are told, and save the rest.
#[test]
fn the_workers_of_a_killed_campaign_stop() {
    let root = TestDir::new("fuzz-killed-workers");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-GONE", PATH_TARGET) {
        return;
    }
    let mut child = start(&work, "H-GONE", &["--workers", "2"]);
    let workers = [0, 1].map(|n| work.join(format!("worker-H-GONE-{n}")));
    wait_until("inputs of each worker", || {
        workers
            .iter()
            .all(|worker| has_path(&queue(worker, "H-GONE")))
    });
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("the workers' end", || processes_of(&work).is_empty());
    for worker in &workers {
        let summary = worker.join("fuzz_runs/H-GONE-latest.json");
        assert_eq!(summary.is_file(), cfg!(target_os = "linux"));
    }

    // Which takes it in, and its workers start from it.
    assert!(!has_path(&queue(&work, "H-GONE")));
    let next = start(
        &work,
        "H-GONE",
        &[
            "--workers",
            "2",
            "--iterations",
            "1000",
            "--no-saved-corpus",
        ],
    );
    let output = next.wait_with_output().unwrap();
    assert!(output.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let taken_in = summary["sync"]["seed_inputs_loaded"].as_u64().unwrap();
    assert!(taken_in >= 4, "p, pa, pat and path: {summary}");
    assert!(has_path(&queue(&work, "H-GONE")), "{summary}");
}
