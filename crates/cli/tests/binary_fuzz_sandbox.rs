// SPDX-License-Identifier: Apache-2.0

//! What `--sandbox` promises of `bhf binary fuzz` (#447): the target, which is
//! not trusted, runs in the sandbox that was asked for or not at all, in the
//! campaign and in a replay and a minimization of what it found.

#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// Set to `1` where both sandboxes work, so that a test of one fails there in
/// place of skipping.
const SANDBOXES_REQUIRED: &str = "BHF_OSSFUZZ_SANDBOX";
const SANDBOXES: [&str; 2] = ["firejail", "bubblewrap"];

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

fn bhf(command: &[&str]) -> Command {
    let mut bhf = Command::new(env!("CARGO_BIN_EXE_bhf"));
    bhf.args(command).env_remove("TMPDIR");
    support::configure_runtrace_shim(&mut bhf);
    bhf
}

fn binary_fuzz(target: &Path, work: &Path, sandbox: &[&str]) -> Command {
    let mut command = bhf(&["binary", "fuzz", "--engine", "builtin"]);
    command
        .arg(target)
        .arg("--work-dir")
        .arg(work)
        .args(sandbox);
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_json(output: &Output) -> Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn finding(work: &Path, id: &str) -> Value {
    let file = work.join("results/findings").join(id).join("finding.json");
    serde_json::from_slice(&fs::read(&file).unwrap()).unwrap()
}

/// An executable script `name` in `dir`.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A sandbox tool that starts the program and does nothing else.
fn stand_in(dir: &Path, name: &str) -> PathBuf {
    let run = "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
    script(dir, name, run)
}

/// Says on stderr what it could do, and crashes on an input that starts with
/// `CRASH`, or with another word as that says.
const TARGET: &str = r#"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void writes(const char *what, const char *path) {
  int file = open(path, O_CREAT | O_WRONLY, 0600);
  fprintf(stderr, "%s: %s\n", what, file >= 0 ? "written" : "refused");
  if (file >= 0) close(file);
}

static void connects(void) {
  struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(PORT)};
  int out = socket(AF_INET, SOCK_STREAM, 0);
  inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
  int made = connect(out, (struct sockaddr *)&to, sizeof to) == 0;
  fprintf(stderr, "network: %s\n", made ? "connected" : "refused");
  close(out);
}

int main(int argc, char **argv) {
  char input[16] = {0};
  int from = argc > 1 ? open(argv[argc - 1], O_RDONLY) : 0;
  if (from < 0 || read(from, input, sizeof input - 1) < 0) {
    fprintf(stderr, "no input\n");
    return 7;
  }
  if (strncmp(input, "HANG", 4) == 0) for (;;) pause();
  if (strncmp(input, "SIGNAL", 6) == 0) raise(SIGSEGV);
  if (strncmp(input, "CRASH", 5) != 0) return 0;
  FILE *scratch = tmpfile();
  fprintf(stderr, "temporary file: %s\n", scratch ? "written" : "refused");
  writes("outside", OUTSIDE);
  writes("beside the input", BESIDE);
  connects();
  fprintf(stderr, "processes: %s\n", kill(HOST, 0) == 0 ? "seen" : "hidden");
  return 42;
}
"#;

/// [`TARGET`] in `dir`, with the file it writes outside of its work dir, and the
/// listener it connects to.
struct Target {
    program: PathBuf,
    outside: PathBuf,
    beside: PathBuf,
    listener: TcpListener,
}

impl Target {
    fn build(dir: &Path) -> Option<Self> {
        let cc = Command::new("cc").arg("--version").output().is_ok();
        if !support::require_tool(cc, "cc") {
            eprintln!("skipping: no C compiler");
            return None;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let outside = dir.join("outside");
        let beside = dir.join("work/binary_fuzz/tmp/beside");
        let quoted = |path: &Path| format!("{:?}", path.display().to_string());
        let source = TARGET
            .replace("PORT", &listener.local_addr().unwrap().port().to_string())
            .replace("OUTSIDE", &quoted(&outside))
            .replace("BESIDE", &quoted(&beside))
            .replace("HOST", &std::process::id().to_string());
        let program = dir.join("target");
        fs::write(dir.join("target.c"), source).unwrap();
        let built = Command::new("cc")
            .arg("-o")
            .arg(&program)
            .arg(dir.join("target.c"))
            .output()
            .unwrap();
        assert!(built.status.success(), "{}", stderr(&built));
        Some(Self {
            program,
            outside,
            beside,
            listener,
        })
    }

    /// Whether it got out since the last look: by the file, and by the network.
    fn got_out(&self) -> (bool, bool) {
        let _ = fs::remove_file(&self.beside);
        let written = fs::remove_file(&self.outside).is_ok();
        (written, self.listener.accept().is_ok())
    }
}

const HELD: &str = "temporary file: written\noutside: refused\nbeside the input: refused\n\
                    network: refused\nprocesses: hidden\n";
const FREE: &str = "temporary file: written\noutside: written\nbeside the input: written\n\
                    network: connected\nprocesses: seen\n";

/// A target that writes outside of the work directory and opens a connection does
/// neither in the sandbox, which the run and the finding record; so it is when the
/// finding is replayed and minimized, unless another sandbox is asked for.
#[test]
fn a_target_is_held_in_its_sandbox() {
    for sandbox in SANDBOXES.into_iter().filter(|sandbox| works(sandbox)) {
        for mode in ["stdin", "file"] {
            let dir = TestDir::new(&format!("binary-{sandbox}-{mode}"));
            let Some(target) = Target::build(&dir) else {
                return;
            };
            let work = dir.join("work");
            let output = binary_fuzz(&target.program, &work, &["--sandbox", sandbox])
                .args(["--input-mode", mode, "--seed-input", "CRASH and more"])
                .output()
                .unwrap();
            let run = run_json(&output);
            assert_eq!(target.got_out(), (false, false), "{sandbox} {mode}");
            assert_eq!(run["sandbox"]["mode"], sandbox, "{run:#}");
            assert_eq!(run["sandbox"]["strict"], true, "{run:#}");
            assert!(run["sandbox"]["tool"].is_string(), "{run:#}");
            assert_eq!(run["findings"], serde_json::json!(["BF-0001"]), "{run:#}");
            let found = finding(&work, "BF-0001");
            assert_eq!(found["crash"]["exit_code"], 42, "{found:#}");
            assert_eq!(found["command"]["sandbox"], sandbox, "{found:#}");
            let dir = work.join("results/findings/BF-0001");
            let said = fs::read_to_string(dir.join("sanitizer.log")).unwrap();
            assert_eq!(said, HELD, "{sandbox} {mode}");

            let again = |command: &str, more: &[&str]| {
                bhf(&[command])
                    .arg(&dir)
                    .arg("--harness")
                    .arg(&target.program)
                    .args(more)
                    .output()
                    .unwrap()
            };
            let replayed = again("replay", &["--show-output"]);
            let stdout = String::from_utf8_lossy(&replayed.stdout).into_owned();
            assert!(replayed.status.success(), "{stdout}{}", stderr(&replayed));
            assert!(
                stdout.contains("MATCH") && stdout.contains(sandbox),
                "{stdout}"
            );
            assert_eq!(target.got_out(), (false, false), "{sandbox} {mode}");
            let minimized = again("minimize", &[]);
            assert!(minimized.status.success(), "{}", stderr(&minimized));
            assert_eq!(target.got_out(), (false, false), "{sandbox} {mode}");
            assert_eq!(fs::read(dir.join("min_testcase.bin")).unwrap(), b"CRASH");
            // What it says is another thing there, and so the crash is another.
            let free = again("replay", &["--sandbox", "none"]);
            assert_eq!(free.status.code(), Some(3), "{}", stderr(&free));
            assert_eq!(target.got_out(), (true, true), "{sandbox} {mode}");
        }
    }
}

/// Without `--sandbox` the target runs as it did, and the run says so.
#[test]
fn a_target_without_a_sandbox_is_not_held() {
    let dir = TestDir::new("binary-no-sandbox");
    let Some(target) = Target::build(&dir) else {
        return;
    };
    let work = dir.join("work");
    let output = binary_fuzz(&target.program, &work, &[])
        .args(["--seed-input", "CRASH"])
        .output()
        .unwrap();
    assert_eq!(run_json(&output)["sandbox"]["mode"], "none");
    assert_eq!(finding(&work, "BF-0001")["command"]["sandbox"], "none");
    let said = work.join("results/findings/BF-0001/sanitizer.log");
    assert_eq!(fs::read_to_string(said).unwrap(), FREE);
    assert_eq!(target.got_out(), (true, true));
}

/// How a run ended is the target's own end, and not that of what started it.
#[test]
fn a_signal_and_a_hang_are_seen_through_the_sandbox() {
    let tools = TestDir::new("binary-end-tools");
    let tool = stand_in(&tools, "firejail");
    let stood_in = [
        "--sandbox",
        "firejail",
        "--sandbox-tool",
        tool.to_str().unwrap(),
    ];
    let mut asked = vec![("stand-in", stood_in.to_vec())];
    for sandbox in SANDBOXES.into_iter().filter(|sandbox| works(sandbox)) {
        asked.push((sandbox, vec!["--sandbox", sandbox]));
    }
    for (name, sandbox) in asked {
        let dir = TestDir::new(&format!("binary-end-{name}"));
        let Some(target) = Target::build(&dir) else {
            return;
        };
        let crash = |seed: &str| {
            let work = dir.join(seed);
            let output = binary_fuzz(&target.program, &work, &sandbox)
                .args(["--seed-input", seed, "--timeout-ms", "700"])
                .output()
                .unwrap();
            assert_eq!(run_json(&output)["findings"][0], "BF-0001", "{name} {seed}");
            finding(&work, "BF-0001")["crash"].clone()
        };
        let signal = crash("SIGNAL");
        let signature = signal["signature"].as_str().unwrap();
        assert!(signature.starts_with("signal:11:"), "{name}: {signal:#}");
        assert_eq!(signal["exit_code"], Value::Null, "{name}: {signal:#}");
        let hang = crash("HANG");
        assert_eq!(hang["signature"], "timeout", "{name}: {hang:#}");
    }
}

/// A sandbox that does not work, or that would leave the target the network, is
/// refused with the reason before anything is written, let alone run.
#[test]
fn no_usable_sandbox_refuses_before_the_campaign() {
    let dir = TestDir::new("binary-refused");
    let started = dir.join("started");
    let target = script(&dir, "target", &format!("touch '{}'", started.display()));
    let (nothing, broken) = (dir.join("no-tools"), dir.join("broken-tools"));
    let no_network = dir.join("no-network-namespace");
    for tools in [&nothing, &broken, &no_network] {
        fs::create_dir(tools).unwrap();
    }
    for tool in ["bwrap", "firejail"] {
        script(&broken, tool, "echo \"$0: no user namespaces\" >&2\nexit 1");
    }
    let body = "case \"$*\" in *--unshare-net*) echo 'no network namespace' >&2; exit 1;; esac\n\
                while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
    script(&no_network, "bwrap", body);
    let work = dir.join("work");
    for (sandbox, tools, why) in [
        ("auto", &nothing, "is not installed"),
        ("firejail", &nothing, "is not installed"),
        ("bubblewrap", &nothing, "is not installed"),
        ("auto", &broken, "no user namespaces"),
        ("firejail", &broken, "no user namespaces"),
        ("bubblewrap", &broken, "no user namespaces"),
        ("auto", &no_network, "no network namespace"),
        ("bubblewrap", &no_network, "no network namespace"),
    ] {
        let output = binary_fuzz(&target, &work, &["--sandbox", sandbox])
            .env("PATH", tools)
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{sandbox}: {stderr}");
        assert!(stderr.contains(why), "{sandbox}: {stderr}");
        assert!(!started.exists(), "{sandbox} ran the target");
        assert!(!work.exists(), "{sandbox} started a campaign");
    }
}

/// What cannot work in a sandbox is refused too, and not done without one.
#[test]
fn what_does_not_work_in_a_sandbox_is_refused() {
    let dir = TestDir::new("binary-refused-with");
    let started = dir.join("started");
    let target = script(&dir, "target", &format!("touch '{}'", started.display()));
    let tool = stand_in(&dir, "firejail");
    let work = dir.join("work");
    for (more, why) in [
        (
            &["--collector", "/bin/true"][..],
            "from outside of its sandbox",
        ),
        (&["--runner", "wine"], "Wine writes to its prefix"),
    ] {
        let output = binary_fuzz(&target, &work, &["--sandbox", "firejail"])
            .arg("--sandbox-tool")
            .arg(&tool)
            .args(more)
            .output()
            .unwrap();
        let stderr = stderr(&output);
        assert_eq!(output.status.code(), Some(1), "{more:?}: {stderr}");
        assert!(stderr.contains(why), "{more:?}: {stderr}");
        assert!(!started.exists() && !work.exists(), "{more:?}");
    }
}

/// bhf writes in the directory that is the target's, outside of the sandbox: it
/// does not follow the links that the target leaves there.
#[test]
fn a_link_the_target_leaves_is_not_followed() {
    let dir = TestDir::new("binary-links");
    let precious = dir.join("precious");
    // The case directory of the next input, and the log of this one.
    let target = script(
        &dir,
        "target",
        &format!(
            "for name in \"$BHF_CASE_DIR/target.stderr\" \"$BHF_RUNTRACE_LOG\"; do\n\
             rm -f \"$name\"; ln -s '{}' \"$name\"\ndone\necho overwritten >&2",
            precious.display()
        ),
    );
    let tool = stand_in(&dir, "firejail");
    fs::write(&precious, "kept").unwrap();
    let output = binary_fuzz(&target, &dir.join("work"), &["--sandbox", "firejail"])
        .arg("--sandbox-tool")
        .arg(&tool)
        .args(["--runtime-oracles", "on", "--iterations", "3"])
        .args([
            "--oracle-command",
            "grep -q overwritten \"$BHF_TARGET_STDERR\"",
        ])
        .output()
        .unwrap();
    let run = run_json(&output);
    assert_eq!(run["executions"], 3, "{run:#}");
    assert_eq!(fs::read_to_string(&precious).unwrap(), "kept");
    // The hook still gets what the target wrote.
    assert!(
        !stderr(&output).contains("oracle error"),
        "{}",
        stderr(&output)
    );
    assert_eq!(run["findings"], serde_json::json!([]), "{run:#}");
}

/// The runtime oracles see in a sandbox what they see outside of it: the shim is
/// loaded there, told of the input, and writes its log.
#[test]
fn the_runtime_oracles_work_in_a_sandbox() {
    let source = "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\
         int main(void) {\n  char input[64] = {0};\n\
           if (read(0, input, sizeof input - 1) > 0) (void)!system(input);\n\
           return 0;\n}\n";
    for sandbox in SANDBOXES.into_iter().filter(|sandbox| works(sandbox)) {
        let dir = TestDir::new(&format!("binary-oracles-{sandbox}"));
        fs::write(dir.join("target.c"), source).unwrap();
        let target = dir.join("target");
        let built = Command::new("cc")
            .arg("-o")
            .arg(&target)
            .arg(dir.join("target.c"))
            .status();
        if !support::require_tool(built.is_ok_and(|status| status.success()), "cc") {
            eprintln!("skipping: no C compiler");
            return;
        }
        let work = dir.join("work");
        let output = binary_fuzz(&target, &work, &["--sandbox", sandbox])
            .args(["--runtime-oracles", "on", "--iterations", "4"])
            .args([
                "--seed-input",
                "true some_word",
                "--seed-input",
                "true another_one",
            ])
            .output()
            .unwrap();
        let run = run_json(&output);
        let ids = run["findings"].as_array().unwrap();
        let semantic = ids
            .iter()
            .map(|id| finding(&work, id.as_str().unwrap()))
            .find(|finding| finding["kind"] == "binary_semantic");
        let found = semantic.unwrap_or_else(|| panic!("{sandbox}: {run:#}"));
        assert_eq!(found["command"]["sandbox"], sandbox, "{found:#}");
        let dir = work
            .join("results/findings")
            .join(found["id"].as_str().unwrap());
        let replayed = bhf(&["replay"])
            .arg(&dir)
            .arg("--harness")
            .arg(&target)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&replayed.stdout).into_owned();
        assert!(replayed.status.success(), "{stdout}{}", stderr(&replayed));
        assert!(stdout.contains(sandbox), "{stdout}");
    }
}
