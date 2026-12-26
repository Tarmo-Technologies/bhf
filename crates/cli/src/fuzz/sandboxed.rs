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
use super::{MAX_HARNESS_OUTPUT_ENV, MOST_HARNESS_OUTPUT_BYTES};
use replay_min::HarnessFile;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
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
/// How often a run is made whose sandbox ended before it did.
const RUN_ATTEMPTS: usize = 3;
/// How much longer than its limits a run may take to be answered.
const ANSWER_SLACK: Duration = Duration::from_secs(30);
/// How many are kept for the runs to come. Runs that write to other directories
/// need other ones, and two threads run harnesses at once.
const MOST_KEPT: usize = 4;
/// The longest line that is heard. What is in the sandbox beside the target is
/// not to be trusted with more.
const LONGEST_LINE: u64 = 64 * 1024;
/// How much bhf itself writes to the stderr of a run, at most.
const NOTES: usize = 4 * 1024;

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
    from.by_ref().take(LONGEST_LINE).read_line(&mut line)?;
    let said = serde_json::from_str(&line)?;
    let mut stderr = Vec::new();
    if let Said::Ran { stderr: length, .. } = said {
        if length > longest_stderr() {
            return Err(std::io::Error::other("more stderr than is kept of a run"));
        }
        stderr = vec![0; length];
        from.read_exact(&mut stderr)?;
    }
    Ok((said, stderr))
}

/// The longest stderr of a run. What is kept of one depends on the memory that
/// is free at the time, which may be less by the time that it is heard.
fn longest_stderr() -> usize {
    crate::resource_limits::env_usize(MAX_HARNESS_OUTPUT_ENV)
        .unwrap_or(MOST_HARNESS_OUTPUT_BYTES)
        .saturating_add(NOTES)
}

/// Remember this process's program as bhf's if `argv` is what it was started
/// with. A test that calls bhf's command line in its own process is not bhf.
pub(crate) fn remember_bhf(argv: &[OsString]) {
    let started_so = std::env::args_os().eq(argv.iter().map(OsString::as_os_str));
    if let (true, Ok(program)) = (started_so, std::env::current_exe()) {
        // A sandbox in which bhf does not start is none for a harness.
        replay_min::try_sandboxes_with(program.clone(), SERVE);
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
    keep_the_target_out();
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

/// Keep this process's files in `/proc` from the harness it starts, which the
/// same user runs: what is written to its stdout there would be taken for its
/// own word.
fn keep_the_target_out() {
    // SAFETY: prctl(2) only marks this process, and not what it executes.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0)
    };
}

/// Make `run` in the sandbox of its runner, or say why there was no run. `None`
/// when it is to be made without one.
pub(super) fn run(run: &OneRun, cancel: Option<&AtomicBool>) -> Option<Result<Ran, String>> {
    let mut attempt = 1;
    loop {
        let (command, mut server) = match serving(run) {
            Ok(serving) => serving?,
            Err(why) if bhf().is_none() && run.runner.may_go_without_its_sandbox() => {
                crate::runner::say_there_is_no_sandbox(&why);
                return None;
            }
            Err(why) => return Some(Err(why)),
        };
        let ran = server.run(run, cancel);
        if server.waits {
            keep(command, server);
        }
        match ran {
            // It says nothing of the input that the sandbox is gone.
            Err(NoAnswer::Gone) if attempt < RUN_ATTEMPTS => attempt += 1,
            ran => return Some(ran.map_err(|no_answer| no_answer.to_error(run))),
        }
    }
}

/// Why a server did not say how a run ended.
enum NoAnswer {
    /// It is not there any more.
    Gone,
    Cancelled,
    TooLate,
    /// There was no run.
    NotRun(String),
}

impl NoAnswer {
    fn to_error(&self, run: &OneRun) -> String {
        let why = match self {
            Self::Gone => "lost its sandbox",
            Self::Cancelled => "was cancelled",
            Self::TooLate => "was not answered by its sandbox",
            Self::NotRun(why) => return why.clone(),
        };
        let harness = run.runner.harness_path().display();
        format!("the run of harness '{harness}' {why}")
    }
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
        let input = HarnessFile::Input(&run.inputs[0]);
        let command = run.runner.command_in_its_sandbox(starts, input);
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

/// Start `command` from a thread that is there as long as bhf is. The kernel
/// ends a sandbox that is to end with its parent when the thread that started it
/// ends, and a server is kept for longer than the thread that needed it first.
fn spawn_from_a_lasting_thread(command: Command) -> std::io::Result<Child> {
    type Start = (Command, mpsc::Sender<std::io::Result<Child>>);
    static STARTER: OnceLock<mpsc::Sender<Start>> = OnceLock::new();
    let starter = STARTER.get_or_init(|| {
        let (ask, asked) = mpsc::channel::<Start>();
        std::thread::spawn(move || {
            for (mut command, started) in asked {
                let _ = started.send(command.spawn());
            }
        });
        ask
    });
    let (tell, started) = mpsc::channel();
    let gone = || std::io::Error::other("the thread that starts sandboxes is gone");
    starter.send((command, tell)).map_err(|_| gone())?;
    started.recv().map_err(|_| gone())?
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
        let mut process =
            spawn_from_a_lasting_thread(command).map_err(|error| error.to_string().into_bytes())?;
        let stderr = drain_child_stderr(process.stderr.take());
        let (asks, stdout) = process.stdin.take().zip(process.stdout.take()).unwrap();
        // The next is not heard before the last is asked for.
        let (tell, said) = mpsc::sync_channel(0);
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

    fn run(&mut self, run: &OneRun, cancel: Option<&AtomicBool>) -> Result<Ran, NoAnswer> {
        self.waits = false;
        let ask = OneRun {
            runner: run.runner.clone().without_its_sandbox(),
            ..run.clone()
        };
        let ask = serde_json::to_string(&ask).map_err(|why| NoAnswer::NotRun(why.to_string()))?;
        writeln!(self.asks, "{ask}").map_err(|_| NoAnswer::Gone)?;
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
                    return Err(NoAnswer::NotRun(why));
                }
                Ok((Said::Ready, _)) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(NoAnswer::Gone),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if cancel.is_some_and(|cancel| cancel.load(Ordering::SeqCst)) {
                        return Err(NoAnswer::Cancelled);
                    }
                    if Instant::now() >= until {
                        return Err(NoAnswer::TooLate);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn heard(said: &[u8]) -> std::io::Result<(Said, Vec<u8>)> {
        hear(&mut BufReader::new(said))
    }

    fn ran(stderr: usize) -> Vec<u8> {
        let said = Said::Ran {
            status: 0,
            took: Duration::ZERO,
            stderr,
        };
        (serde_json::to_string(&said).unwrap() + "\n").into_bytes()
    }

    /// The target runs beside what says how its run ended, so neither a length
    /// nor a line can make bhf take more memory than a run is worth.
    #[test]
    fn no_more_is_heard_than_a_run_can_say() {
        let (_, stderr) = heard(&[&ran(3)[..], b"abc"].concat()).unwrap();
        assert_eq!(stderr, b"abc");
        // A length is refused, or only missed at the end of what there is.
        let kind_of = |length: usize| heard(&ran(length)).err().unwrap().kind();
        assert_eq!(kind_of(longest_stderr() + 1), std::io::ErrorKind::Other);
        let most_kept = MOST_HARNESS_OUTPUT_BYTES;
        assert_eq!(kind_of(most_kept), std::io::ErrorKind::UnexpectedEof);

        let endless = std::io::repeat(b'x').take(1 << 30);
        let mut endless = BufReader::new(endless);
        assert!(hear(&mut endless).is_err());
        let left = endless.get_ref().limit();
        assert!(left > (1 << 30) - 2 * LONGEST_LINE, "{left} bytes are left");
    }
}
