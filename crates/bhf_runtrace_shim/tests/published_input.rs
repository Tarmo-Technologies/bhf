// SPDX-License-Identifier: Apache-2.0
//! The input an interpreter's driver publishes for the shim, which compares a
//! sink's argument with it, and starts over with it what belongs to one input.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::Value;

mod support;
use support::Probe;

fn events(log: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(log).unwrap();
    let parsed = text.lines().map(|line| serde_json::from_str(line).unwrap());
    parsed.collect()
}

/// One of bhf's interpreted lanes: its driver, started the way its launcher
/// starts it, and two targets for it.
struct Lane {
    program: &'static str,
    arg: &'static str,
    driver: &'static str,
    harness: &'static str,
    /// Opens the path an input begins with.
    opens: &'static str,
    /// Reads the clock 1000 times and more, and writes the first reading on a
    /// line of the file that `TIMES` names.
    clocks: &'static str,
}

const LANES: [Lane; 5] = [
    Lane {
        program: "python3",
        arg: "-B",
        driver: "python_runtime/bhf_driver.py",
        harness: "harness.py",
        opens: "\
def bhf_run_one(data):
    try:
        open(data[:15]).close()
    except OSError:
        pass
",
        clocks: "\
import os, time
def bhf_run_one(data):
    times = [time.monotonic() for _ in range(1000)]
    with open(os.environ['TIMES'], 'a') as file:
        file.write(f'{times[0]}\\n')
",
    },
    Lane {
        program: "ruby",
        arg: "--disable-gems",
        driver: "ruby_runtime/bhf_driver.rb",
        harness: "harness.rb",
        opens: "\
def bhf_run_one(data)
  File.open(data.byteslice(0, 15)).close
rescue SystemCallError
  nil
end
",
        clocks: "\
def bhf_run_one(data)
  times = Array.new(1000) { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  File.write(ENV['TIMES'], \"#{times[0]}\\n\", mode: 'a')
end
",
    },
    Lane {
        program: "php",
        arg: "-n",
        driver: "php_runtime/bhf_driver.php",
        harness: "harness.php",
        opens: "<?php return function (string $data) { @fopen(substr($data, 0, 15), 'r'); };",
        clocks: "\
<?php return function (string $data) {
    for ($i = 0; $i < 1000; $i++) $times[] = microtime(true);
    file_put_contents(getenv('TIMES'), \"$times[0]\\n\", FILE_APPEND);
};
",
    },
    Lane {
        program: "perl",
        arg: "-d:BhfCov",
        driver: "perl_runtime/bhf_driver.pl",
        harness: "harness.pl",
        opens: "\
package bhfgen;
sub bhf_run_one { open(my $file, '<', substr($_[0], 0, 15)); }
1;
",
        clocks: "\
package bhfgen;
use Time::HiRes;
sub bhf_run_one {
    my @times = map { Time::HiRes::time() } 1 .. 1000;
    open(my $file, '>>', $ENV{TIMES});
    print $file \"$times[0]\\n\";
    close($file);
}
1;
",
    },
    Lane {
        program: "lua",
        arg: "-",
        driver: "lua_runtime/bhf_driver.lua",
        harness: "harness.lua",
        opens: "return function(data) io.open(data:sub(1, 15), 'r') end",
        clocks: "\
return function(data)
  local first = os.clock()
  for _ = 1, 1000 do os.clock() end
  local file = io.open(os.getenv('TIMES'), 'a')
  file:write(first, '\\n')
  file:close()
end
",
    },
];

/// A lane's driver at work, in a directory of its own.
struct Driver {
    dir: tempfile::TempDir,
    child: Child,
}

impl Lane {
    /// Start the driver for `target`, with `shim` preloaded if there is one;
    /// `None`, with a note, where the interpreter is not installed.
    fn start(&self, target: &str, shim: Option<&Path>) -> Option<Driver> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = support::test_dir();
        let harness = dir.path().join(self.harness);
        std::fs::write(&harness, target).unwrap();
        let mut command = Command::new(self.program);
        if self.arg != "-" {
            command.arg(self.arg);
        }
        command
            .arg(root.join(self.driver))
            .env("BHF_FRAMED", "1")
            .env("BHF_HARNESS", &harness)
            .env("BHF_HARNESS_MODULE", "harness")
            .env("PYTHONPATH", dir.path())
            .env("PERL5LIB", root.join("perl_runtime"))
            .env("BHF_SHIM_INPUT_FILE", dir.path().join("input.bin"))
            .env("BHF_RUNTRACE_LOG", dir.path().join("runtrace.jsonl"))
            .env("BHF_RUNTRACE_MODE", "audit")
            .env("BHF_FAKE_CLOCK", "1")
            .env("TIMES", dir.path().join("times"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(shim) = shim {
            command.env("LD_PRELOAD", shim);
        }
        let Ok(child) = command.spawn() else {
            eprintln!("skipping {}: not installed", self.program);
            return None;
        };
        let mut driver = Driver { dir, child };
        driver.wait_for_sync();
        Some(driver)
    }
}

impl Driver {
    fn wait_for_sync(&mut self) {
        let answer = self.child.stdout.as_mut().unwrap().read_exact(&mut [0]);
        answer.expect("the driver answers");
    }

    /// Run `input`, and come back when the driver has.
    fn run(&mut self, input: &[u8]) {
        let frames = self.child.stdin.as_mut().unwrap();
        let length = u32::try_from(input.len()).unwrap();
        frames.write_all(&length.to_le_bytes()).unwrap();
        frames.write_all(input).unwrap();
        self.wait_for_sync();
    }

    /// The file a driver writes its inputs to when the shim has none for them.
    fn input_file(&self) -> PathBuf {
        let name = format!("input.bin.{}", self.child.id());
        self.dir.path().join(name)
    }

    /// End the driver, and return what the shim logged.
    fn finish(mut self) -> Vec<Value> {
        drop(self.child.stdin.take());
        let status = self.child.wait().unwrap();
        assert!(status.success(), "{status}");
        assert!(!self.input_file().exists(), "the driver leaves no file");
        events(&self.dir.path().join("runtrace.jsonl"))
    }
}

/// Which of `paths` no event says came from the input.
fn untainted<'a>(paths: &'a [String], events: &[Value]) -> Vec<&'a String> {
    let tainted = |path: &&String| {
        let mut opened = events.iter().filter(|event| event["p"] == path.as_str());
        opened.any(|event| event["u"] == 1)
    };
    paths.iter().filter(|path| !tainted(path)).collect()
}

/// Inputs of the same length that follow each other within a clock tick are
/// told apart, and none is written to disk.
#[test]
fn a_sink_is_compared_with_the_input_that_reached_it() {
    let Some(shim) = support::shim_so() else {
        return;
    };
    let paths: Vec<String> = (0..200).map(|n| format!("/bhf-probe/{n:04}")).collect();
    let mut missed = Vec::new();
    for lane in &LANES {
        let Some(mut driver) = lane.start(lane.opens, Some(&shim)) else {
            continue;
        };
        for path in &paths {
            driver.run(path.as_bytes());
        }
        let on_disk = driver.input_file().exists();
        let untainted = untainted(&paths, &driver.finish()).len();
        if on_disk || untainted > 0 {
            missed.push((lane.program, on_disk, untainted));
        }
    }
    assert_eq!(missed, []);
}

/// Of an input that is longer than the shim has room for, it gets the start,
/// at either place of its file.
#[test]
fn a_very_long_input_is_cut() {
    let Some(shim) = support::shim_so() else {
        return;
    };
    let paths = ["/bhf-probe/0001", "/bhf-probe/0002"].map(String::from);
    for lane in &LANES {
        let Some(mut driver) = lane.start(lane.opens, Some(&shim)) else {
            continue;
        };
        for path in &paths {
            let mut long = path.clone().into_bytes();
            long.resize(17 << 20, b'.');
            driver.run(&long);
        }
        let events = driver.finish();
        assert_eq!(untainted(&paths, &events), [""; 0], "{}", lane.program);
    }
}

/// Each input takes a second of the virtual clock and more. All begin at the
/// same time, give or take what the interpreter reads for itself.
#[test]
fn each_input_starts_the_clock_over() {
    let Some(shim) = support::shim_so() else {
        return;
    };
    let mut going_on = Vec::new();
    for lane in &LANES {
        let Some(mut driver) = lane.start(lane.clocks, Some(&shim)) else {
            continue;
        };
        for input in ["first", "second", "third"] {
            driver.run(input.as_bytes());
        }
        let times = std::fs::read_to_string(driver.dir.path().join("times")).unwrap();
        let times: Vec<f64> = times.lines().map(|time| time.parse().unwrap()).collect();
        assert_eq!(times.len(), 3, "{}", lane.program);
        if times.iter().any(|time| (time - times[0]).abs() > 0.5) {
            going_on.push((lane.program, times));
        }
        driver.finish();
    }
    assert_eq!(going_on, []);
}

/// A shim that has no file for the inputs reads the one the driver writes.
#[test]
fn without_the_shims_file_a_driver_writes_one() {
    for lane in &LANES {
        let Some(mut driver) = lane.start(lane.opens, None) else {
            continue;
        };
        std::fs::write(driver.dir.path().join("runtrace.jsonl"), "").unwrap();
        for input in ["first", "an input that is longer", "third"] {
            driver.run(input.as_bytes());
            let published = std::fs::read(driver.input_file()).unwrap();
            assert_eq!(published, input.as_bytes(), "{}", lane.program);
        }
        driver.finish();
    }
}

/// Publishes the input that is its second argument in the file the first one
/// names with the process id behind it, as a driver does that does not know the
/// shim's own file, then opens the path the input holds. The call comes after
/// a deep one that left no zero on the stack.
const PROBE: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) static void fill_stack(void) {
    volatile char used[65536];
    for (unsigned i = 0; i < sizeof used; i++) used[i] = 0x25;
}

int main(int argc, char **argv) {
    char name[4096];
    int fd;
    snprintf(name, sizeof name, "%s.%d", argv[1], (int)getpid());
    fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, argv[2], strlen(argv[2])) < 0) return 2;
    close(fd);
    fill_stack();
    open("/bhf-probe/from-the-input", O_RDONLY);
    return 0;
}
"#;

#[test]
fn a_path_from_an_input_in_the_drivers_file_is_tainted() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    let logs = probe.path("log");
    std::fs::create_dir(&logs).unwrap();
    let log = logs.join("runtrace.jsonl");
    let input = logs.join("input.bin");
    let mut command = probe.command(&log);
    command.env("BHF_SHIM_INPUT_FILE", &input);
    command.arg(&input).arg("open /bhf-probe/from-the-input");
    let status = command.status().unwrap();
    assert!(status.success(), "{status}");
    let events = events(&log);
    let open = events
        .iter()
        .find(|event| event["p"] == "/bhf-probe/from-the-input")
        .expect("the open is logged");
    assert_eq!((&open["u"], &open["o"]), (&1.into(), &5.into()));
}

/// Handles each line it gets in a child, which opens the path the line holds.
const SERVICE: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    char path[4096];
    while (fgets(path, sizeof path, stdin)) {
        path[strcspn(path, "\n")] = 0;
        if (fork() == 0) {
            open(path, O_RDONLY);
            _exit(0);
        }
        wait(NULL);
        puts("handled");
        fflush(stdout);
    }
    return 0;
}
"#;

/// The session lane puts the session in flight in one file for all processes
/// of the service, and replaces that by renaming.
#[test]
fn a_child_of_a_service_is_compared_with_the_session_in_flight() {
    let Some(probe) = Probe::compile(SERVICE) else {
        return;
    };
    let logs = probe.path("log");
    std::fs::create_dir(&logs).unwrap();
    let (log, session) = (logs.join("runtrace.jsonl"), logs.join("session.bin"));
    let mut command = probe.command(&log);
    command.env("BHF_SHIM_INPUT_FILE", &session);
    command.env("BHF_SHIM_INPUT_FILE_SHARED", "1");
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut service = command.spawn().unwrap();
    let mut lines = service.stdin.take().unwrap();
    let mut answers = BufReader::new(service.stdout.take().unwrap()).lines();
    let paths: Vec<String> = (0..50).map(|n| format!("/bhf-probe/{n:04}")).collect();
    for path in &paths {
        let next = logs.join("session.bin.next");
        std::fs::write(&next, format!("open {path}")).unwrap();
        std::fs::rename(&next, &session).unwrap();
        writeln!(lines, "{path}").unwrap();
        assert_eq!(answers.next().unwrap().unwrap(), "handled");
    }
    drop(lines);
    assert!(service.wait().unwrap().success());
    assert_eq!(untainted(&paths, &events(&log)), [""; 0]);
}
