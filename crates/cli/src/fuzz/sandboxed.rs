// SPDX-License-Identifier: Apache-2.0

//! The runs that take a process of their own, in the harness's sandbox.
//!
//! What starts the harness for each of them is bhf itself, started in the
//! sandbox once. The process that is held to its limits, asked for its stack and
//! reaped is then the harness, as it is without a sandbox, and not the sandbox's
//! launcher; and the launcher's own start, of which firejail's takes a quarter
//! of a second and more, is made once and is in no run's time.

use super::{drain_child_stderr, join_stderr_drain, kill_process_group, run_in_a_process};
use super::{OneRun, Ran, PER_SPAWN_CANCEL_CHECK_INTERVAL};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// What bhf is started with, in place of a command, to serve runs.
pub(crate) const SERVE: &str = "__serve-sandboxed-runs";
/// bhf's program, for a sandbox to start.
static BHF: OnceLock<PathBuf> = OnceLock::new();
/// How long it may take to be ready.
const START_LIMIT: Duration = Duration::from_secs(30);
/// How often a start that firejail gave up is made.
const START_ATTEMPTS: usize = 8;
/// How much longer than its limits a run may take to be answered.
const ANSWER_SLACK: Duration = Duration::from_secs(30);
/// How many are kept for the runs to come. Runs that write to other directories
/// need other ones, and two threads run harnesses at once.
const MOST_KEPT: usize = 4;

/// What it says, each in a line of JSON.
#[derive(serde::Serialize, serde::Deserialize)]
enum Said {
    /// It is in the sandbox, and waits for a run.
    Ready,
    /// How a run ended. So many bytes of stderr follow the line.
    Ran {
        status: i32,
        took: Duration,
        stderr: usize,
    },
    /// Why there was no run.
    NotRun(String),
}

fn say(said: &Said, stderr: &[u8]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{}", serde_json::to_string(said)?)?;
    stdout.write_all(stderr)?;
    stdout.flush()
}

fn hear(from: &mut impl BufRead) -> std::io::Result<(Said, Vec<u8>)> {
    let mut line = String::new();
    from.read_line(&mut line)?;
    let said = serde_json::from_str(&line)?;
    let mut stderr = Vec::new();
    if let Said::Ran { stderr: length, .. } = said {
        stderr.resize(length, 0);
        from.read_exact(&mut stderr)?;
    }
    Ok((said, stderr))
}

/// Remember this process's program as bhf's if `argv` is what it was started
/// with. A test that calls bhf's command line in its own process is not bhf.
pub(crate) fn remember_bhf(argv: &[OsString]) {
    let started_so = std::env::args_os().eq(argv.iter().map(OsString::as_os_str));
    if let (true, Ok(program)) = (started_so, std::env::current_exe()) {
        let _ = BHF.set(program);
    }
}

/// bhf's program, when this process is bhf.
pub(super) fn bhf() -> Option<&'static Path> {
    BHF.get().map(PathBuf::as_path)
}

/// Serve the runs asked for on stdin, one after the other, until whoever asks
/// is gone.
pub(crate) fn serve() -> i32 {
    static GONE: AtomicBool = AtomicBool::new(false);
    let (ask, runs) = mpsc::channel::<OneRun>();
    // On a thread of its own, so that a run ends too when bhf is killed.
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let run = line.ok().and_then(|line| serde_json::from_str(&line).ok());
            if !run.is_some_and(|run| ask.send(run).is_ok()) {
                break;
            }
        }
        GONE.store(true, Ordering::SeqCst);
    });
    let mut heard = say(&Said::Ready, b"");
    while let (Ok(()), Ok(run)) = (&heard, runs.recv()) {
        heard = match run_in_a_process(&run, Some(&GONE), None) {
            Ok((output, took)) => {
                let ran = Said::Ran {
                    status: output.status.into_raw(),
                    took,
                    stderr: output.stderr.len(),
                };
                say(&ran, &output.stderr)
            }
            Err(why) => say(&Said::NotRun(why), b""),
        };
    }
    0
}

/// Make `run` in the sandbox of its runner, or say why there was no run. `None`
/// when it is to be made without one.
pub(super) fn run(run: &OneRun, cancel: Option<&AtomicBool>) -> Option<Result<Ran, String>> {
    // What the host does not let bhf do it does not later either.
    static WITHOUT: AtomicBool = AtomicBool::new(false);
    let may_go_without = run.runner.may_go_without_its_sandbox();
    if may_go_without && WITHOUT.load(Ordering::Relaxed) {
        return None;
    }
    let (command, mut server) = match serving(run) {
        Ok(serving) => serving?,
        Err(why) if may_go_without => {
            WITHOUT.store(true, Ordering::Relaxed);
            crate::runner::say_there_is_no_sandbox(&why);
            return None;
        }
        Err(why) => return Some(Err(why)),
    };
    let ran = server.run(run, cancel);
    if server.waits {
        keep(command, server);
    }
    Some(ran)
}

/// Those that wait for a run, each with the command line that started it: the
/// sandboxes that one command line makes are all the same.
static KEPT: Mutex<Vec<(String, Server)>> = Mutex::new(Vec::new());

fn keep(command: String, server: Server) {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    kept.push((command, server));
    let oldest = (kept.len() > MOST_KEPT).then(|| kept.remove(0));
    drop(kept);
    drop(oldest);
}

fn kept(command: &str) -> Option<Server> {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    let at = kept.iter().position(|(by, _)| by == command)?;
    let (_, mut server) = kept.swap_remove(at);
    matches!(server.process.try_wait(), Ok(None)).then_some(server)
}

/// A server in the sandbox of the runner of `run`, and the command line that
/// starts it. `None` when the runner has no sandbox.
fn serving(run: &OneRun) -> Result<Option<(String, Server)>, String> {
    let bhf = bhf();
    let starts = bhf.unwrap_or(run.runner.harness_path());
    let mut why = String::new();
    for _ in 0..START_ATTEMPTS {
        let command = run.runner.command_in_its_sandbox(starts, &run.inputs[0]);
        let Some(command) = command.map_err(|error| error.to_string())? else {
            return Ok(None);
        };
        if bhf.is_none() {
            return Err("this process is not bhf, which starts the harness there".to_owned());
        }
        let line = format!("{command:?}");
        if let Some(server) = kept(&line) {
            return Ok(Some((line, server)));
        }
        match Server::start(command) {
            Ok(server) => return Ok(Some((line, server))),
            Err(stderr) => {
                why = String::from_utf8_lossy(&stderr).trim().to_owned();
                if !replay_min::firejail_gave_up(&stderr) {
                    break;
                }
            }
        }
    }
    let why = why.lines().last().unwrap_or("it said nothing");
    Err(format!(
        "bhf does not start in the harness's sandbox: {why}"
    ))
}

/// bhf in a sandbox, for runs there.
struct Server {
    process: Child,
    asks: ChildStdin,
    said: mpsc::Receiver<(Said, Vec<u8>)>,
    /// Whether it can be asked for a run.
    waits: bool,
}

impl Server {
    /// Start one with `command`, or return what that wrote to stderr.
    fn start(mut command: Command) -> Result<Self, Vec<u8>> {
        command
            .arg(SERVE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        replay_min::process::isolate_process_group(&mut command);
        let mut process = command
            .spawn()
            .map_err(|error| error.to_string().into_bytes())?;
        let stderr = drain_child_stderr(process.stderr.take());
        let (asks, stdout) = process.stdin.take().zip(process.stdout.take()).unwrap();
        let (tell, said) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            while hear(&mut stdout).is_ok_and(|said| tell.send(said).is_ok()) {}
        });
        let mut server = Self {
            process,
            asks,
            said,
            waits: false,
        };
        server.waits = matches!(server.said.recv_timeout(START_LIMIT), Ok((Said::Ready, _)));
        if server.waits {
            return Ok(server);
        }
        drop(server);
        Err(stderr.and_then(join_stderr_drain).unwrap_or_default())
    }

    fn run(&mut self, run: &OneRun, cancel: Option<&AtomicBool>) -> Result<Ran, String> {
        let failed = |why: &str| {
            let harness = run.runner.harness_path().display();
            format!("the run of harness '{harness}' {why}")
        };
        self.waits = false;
        let ask = OneRun {
            runner: run.runner.clone().without_its_sandbox(),
            ..run.clone()
        };
        let ask = serde_json::to_string(&ask).map_err(|error| error.to_string())?;
        writeln!(self.asks, "{ask}").map_err(|_| failed("lost its sandbox"))?;
        let limits = run.timeout + run.stack_on_timeout.unwrap_or_default();
        let until = Instant::now() + limits + ANSWER_SLACK;
        loop {
            match self.said.recv_timeout(PER_SPAWN_CANCEL_CHECK_INTERVAL) {
                Ok((Said::Ran { status, took, .. }, stderr)) => {
                    self.waits = true;
                    let output = Output {
                        status: ExitStatus::from_raw(status),
                        stdout: Vec::new(),
                        stderr,
                    };
                    return Ok((output, took));
                }
                Ok((Said::NotRun(why), _)) => {
                    self.waits = true;
                    return Err(why);
                }
                Ok((Said::Ready, _)) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(failed("lost its sandbox"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
                        return Err(failed("was cancelled"));
                    }
                    if Instant::now() >= until {
                        return Err(failed("was not answered by its sandbox"));
                    }
                }
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        kill_process_group(&mut self.process);
        let _ = self.process.wait();
    }
}
