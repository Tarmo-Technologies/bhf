// SPDX-License-Identifier: Apache-2.0

use crate::capture::{Capture, Keep};
use crate::raised::{closest_to, raised_exceptions, RaisedException};
use crate::sandbox::{Needs, Sandbox, SandboxConfig, SandboxMetadata};
use crate::sanitizer_runtime::SanitizerRuntime;
use corpus::{classify, compute_signature, resolve_handler, Signature, SourceLineMaps};
use event_log::{group_into_testcases, EventReader};
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long one harness run may take before it is killed, with every process
/// it started.
pub const HARNESS_TIMEOUT: Duration = Duration::from_secs(10);

pub fn replay(finding_dir: &Path, harness_path: &Path) -> Result<ReplayResult, ReplayError> {
    let runner = HarnessRunner::direct(harness_path);
    replay_with_runner(finding_dir, &runner)
}

pub fn replay_with_runner(
    finding_dir: &Path,
    runner: &HarnessRunner,
) -> Result<ReplayResult, ReplayError> {
    replay_report_with_runner(finding_dir, runner, &SourceLineMaps::default())
        .map(|report| report.result)
}

/// A replay's verdict with what it compared: the exception the finding
/// records and every exception the replayed testcase raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub result: ReplayResult,
    /// The signature the finding records.
    pub recorded_signature: Signature,
    /// What the finding records it raised; `None` for a finding.json that
    /// holds only a signature.
    pub recorded: Option<RaisedException>,
    /// What the replayed testcase raised, in event-log order: the signatures
    /// the verdict compared.
    pub replayed: Vec<RaisedException>,
}

impl ReplayReport {
    /// The replayed exception the verdict rests on: the one with the recorded
    /// signature on a match; otherwise the one closest to the recorded
    /// exception ([`closest_to`]), whose signature is the `actual` one.
    pub fn deciding(&self) -> Option<&RaisedException> {
        match &self.result {
            ReplayResult::Match => self
                .replayed
                .iter()
                .find(|raised| raised.signature == self.recorded_signature),
            ReplayResult::Mismatch { .. } => closest_to(self.recorded.as_ref(), &self.replayed),
        }
    }
}

/// Replay a finding and describe what both runs raised. `line_maps` maps the
/// instrumented lines in the replayed messages back to the source, as the
/// finding's messages were when it was recorded.
pub fn replay_report_with_runner(
    finding_dir: &Path,
    runner: &HarnessRunner,
    line_maps: &SourceLineMaps,
) -> Result<ReplayReport, ReplayError> {
    let ReplayInput {
        recorded,
        input,
        finding,
    } = load_finding(finding_dir)?;
    let testcases = testcases_for_input_with_runner(runner, &input)?;
    let replayed = raised_exceptions(&testcases, line_maps);
    let mut described = RaisedException::from_finding(&finding);
    // A description whose signature is not the recorded one describes
    // something else.
    described.take_if(|raised| raised.signature != recorded);
    let result = if replayed.iter().any(|raised| raised.signature == recorded) {
        ReplayResult::Match
    } else {
        let actual = closest_to(described.as_ref(), &replayed).map(|raised| raised.signature);
        ReplayResult::Mismatch { recorded, actual }
    };
    Ok(ReplayReport {
        result,
        recorded_signature: recorded,
        recorded: described,
        replayed,
    })
}

pub(crate) struct ReplayInput {
    pub recorded: Signature,
    pub input: Vec<u8>,
    /// The finding.json it was read from.
    pub finding: Value,
}

pub(crate) fn load_finding(finding_dir: &Path) -> Result<ReplayInput, ReplayError> {
    let finding_path = finding_dir.join("finding.json");
    if !finding_path.is_file() {
        return Err(ReplayError::MissingFinding { path: finding_path });
    }
    let testcase_path = finding_dir.join("testcase.bin");
    if !testcase_path.is_file() {
        return Err(ReplayError::MissingTestcase {
            path: testcase_path,
        });
    }

    let bytes = fs::read(&finding_path).map_err(|source| ReplayError::IoAt {
        path: finding_path.clone(),
        source,
    })?;
    let finding: Value = serde_json::from_slice(&bytes).map_err(|source| ReplayError::JsonAt {
        path: finding_path.clone(),
        source,
    })?;
    let recorded =
        finding
            .get("signature")
            .cloned()
            .ok_or_else(|| ReplayError::MissingFinding {
                path: finding_path.clone(),
            })?;
    let recorded: Signature =
        serde_json::from_value(recorded).map_err(|source| ReplayError::JsonAt {
            path: finding_path,
            source,
        })?;
    let input = fs::read(&testcase_path).map_err(|source| ReplayError::IoAt {
        path: testcase_path,
        source,
    })?;

    Ok(ReplayInput {
        recorded,
        input,
        finding,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct HarnessRunner {
    harness_path: PathBuf,
    qemu_user: Option<QemuUserRunner>,
    #[serde(skip, default = "SandboxConfig::none")]
    sandbox: SandboxConfig,
    /// Files and directories the harness reads in its sandbox, besides its own
    /// directory (the LD_PRELOAD runtrace shim's, say, without which the
    /// executable oracles do not fire). Nothing without a sandbox.
    extra_ro_binds: Vec<PathBuf>,
    /// Directories the harness writes to in its sandbox. Nothing without one.
    extra_rw_binds: Vec<PathBuf>,
    /// What the harness has on top of bhf's own environment.
    env: Vec<(String, String)>,
    /// Where the harness starts without a sandbox ([`Self::with_current_dir`]).
    #[serde(default)]
    current_dir: Option<PathBuf>,
    /// How long one run of the harness may take ([`HARNESS_TIMEOUT`]).
    timeout: Duration,
    /// The program a launched harness runs as, in place of the harness file
    /// itself ([`Self::launched`]).
    launch: Option<Launch>,
}

/// The file that a run of the harness needs in its sandbox besides its own.
#[derive(Debug, Clone, Copy)]
pub enum HarnessFile<'a> {
    /// The one with its input.
    Input(&'a Path),
    /// The one that it writes its events to.
    Events(&'a Path),
}

/// How a harness whose `main` is not itself executable runs: the program
/// (an interpreter), its arguments (the driver), and the environment it
/// takes. The input follows the arguments, as it follows `main`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, serde::Deserialize)]
pub struct Launch {
    pub program: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
struct QemuUserRunner {
    program: PathBuf,
    args: Vec<String>,
}

impl HarnessRunner {
    pub fn direct(harness_path: impl Into<PathBuf>) -> Self {
        Self {
            harness_path: harness_path.into(),
            qemu_user: None,
            sandbox: SandboxConfig::none(),
            extra_ro_binds: Vec::new(),
            extra_rw_binds: Vec::new(),
            env: Vec::new(),
            current_dir: None,
            timeout: HARNESS_TIMEOUT,
            launch: None,
        }
    }

    /// A harness at `harness_path` that runs as `launch` (an interpreter on
    /// its driver), as a native Windows host runs the interpreted lanes,
    /// whose `main` is a POSIX shell script there.
    pub fn launched(harness_path: impl Into<PathBuf>, launch: Launch) -> Self {
        Self {
            launch: Some(launch),
            ..Self::direct(harness_path)
        }
    }

    /// The program, arguments and environment this runner launches the
    /// harness as, if it is [`Self::launched`].
    pub fn launch(&self) -> Option<&Launch> {
        self.launch.as_ref()
    }

    pub fn qemu_user(
        program: impl Into<PathBuf>,
        args: Vec<String>,
        harness_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            harness_path: harness_path.into(),
            qemu_user: Some(QemuUserRunner {
                program: program.into(),
                args,
            }),
            sandbox: SandboxConfig::none(),
            extra_ro_binds: Vec::new(),
            extra_rw_binds: Vec::new(),
            env: Vec::new(),
            current_dir: None,
            timeout: HARNESS_TIMEOUT,
            launch: None,
        }
    }

    pub fn with_sandbox(mut self, sandbox: SandboxConfig) -> Self {
        self.sandbox = sandbox;
        self
    }

    /// The runner for a process that is in the harness's sandbox already.
    pub fn without_its_sandbox(self) -> Self {
        self.with_sandbox(SandboxConfig::none())
    }

    /// Whether the harness may run without the sandbox that it has.
    pub fn may_go_without_its_sandbox(&self) -> bool {
        self.sandbox.may_go_without()
    }

    /// The runner of another harness, on this host's own terms, with all else
    /// that this one has.
    pub fn of_harness(&self, harness_path: PathBuf, launch: Option<Launch>) -> Self {
        Self {
            harness_path,
            launch,
            qemu_user: None,
            ..self.clone()
        }
    }

    /// Files and directories for the harness to read in its sandbox.
    pub fn with_ro_binds(mut self, binds: impl IntoIterator<Item = PathBuf>) -> Self {
        self.extra_ro_binds.extend(binds);
        self
    }

    /// Directories for the harness to write to in its sandbox. Those of the
    /// maps and the log that its environment names are always.
    pub fn with_rw_binds(mut self, binds: impl IntoIterator<Item = PathBuf>) -> Self {
        self.extra_rw_binds.extend(binds);
        self
    }

    /// Give the harness `env` on top of bhf's own environment. What only the
    /// harness is to have goes here, and not on the command: a sandbox's tool
    /// would load a preloaded library too, or, when it is a setuid program,
    /// keep it from the harness.
    pub fn with_env(mut self, env: impl IntoIterator<Item = (String, String)>) -> Self {
        self.env.extend(env);
        self
    }

    /// Start the harness in `dir` instead of in bhf's own directory, which is the
    /// user's: a target opens files by names out of its input. In a sandbox it
    /// writes to no directory but its own, so it starts where it did. Nor does an
    /// interpreter move, whose driver may be named by a relative path, or an
    /// emulator, whose arguments may name a sysroot so.
    pub fn with_current_dir(mut self, dir: &Path) -> Self {
        if let (None, None, Ok(dir), Ok(harness)) = (
            &self.launch,
            &self.qemu_user,
            std::path::absolute(dir),
            std::path::absolute(&self.harness_path),
        ) {
            self.harness_path = harness;
            self.current_dir = Some(dir);
        }
        self
    }

    /// Kill a harness run, with every process it started, after `timeout`
    /// instead of [`HARNESS_TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn harness_path(&self) -> &Path {
        &self.harness_path
    }

    /// The qemu-user / wine emulator prefix (`program`, `args`) when this runner
    /// launches the harness under emulation, or `None` for a direct host run.
    /// Lets the per-spawn (argv-file) execution path prepend the same emulator
    /// prefix the framed path already applies via [`Self::command_for_events`],
    /// so a cross-compiled foreign harness runs under emulation there too.
    pub fn qemu_prefix(&self) -> Option<(&Path, &[String])> {
        self.qemu_user
            .as_ref()
            .map(|qemu_user| (qemu_user.program.as_path(), qemu_user.args.as_slice()))
    }

    pub fn sandbox_metadata(&self) -> SandboxMetadata {
        self.sandbox.metadata(self.runtime())
    }

    /// Why the harness runs without a sandbox although the first that works was
    /// to be used; an error when it has to have one that does not work.
    pub fn without_sandbox(&self) -> Result<Option<String>, ReplayError> {
        self.its_sandbox()?;
        Ok(self.sandbox.missing(self.runtime()))
    }

    fn its_sandbox(&self) -> Result<Option<Sandbox>, ReplayError> {
        self.sandbox.sandbox(self.runtime())
    }

    /// Whether the harness can end in a segmentation fault before its `main`,
    /// without a word: its AddressSanitizer needs addresses of its own, and a
    /// container's seccomp profile keeps bhf from turning randomization off.
    pub fn may_fault_before_main(&self) -> bool {
        let runtime = self.runtime();
        runtime.fixed_addresses && runtime.finds_leaks
    }

    /// The sanitizer's runtime in the harness. An emulator runs one of another
    /// machine's in a memory of its own.
    fn runtime(&self) -> SanitizerRuntime {
        if self.qemu_user.is_some() {
            return SanitizerRuntime::default();
        }
        SanitizerRuntime::of(&self.harness_path)
    }

    /// The program that starts the harness, for a message.
    fn executable_path(&self) -> PathBuf {
        let emulator = self.qemu_user.as_ref().map(|qemu_user| &qemu_user.program);
        self.its_sandbox()
            .ok()
            .flatten()
            .map(|sandbox| sandbox.program)
            .unwrap_or_else(|| emulator.unwrap_or(&self.harness_path).clone())
    }

    /// [`Self::command_wrapped`] for a harness that writes its events to
    /// `events_path`.
    pub fn command_for_events(&self, events_path: &Path) -> Result<Command, ReplayError> {
        self.command_with(HarnessFile::Events(events_path))
    }

    /// Build a `Command` that launches the harness under the configured sandbox
    /// and qemu-user prefix, with `input` within its reach, to be read. It does
    /// NOT append `input` as an argv: the caller supplies it per the harness
    /// protocol (a libFuzzer testcase appended as argv, or AFL input piped to
    /// stdin). A sandbox that must be there and is not is an error here, never a
    /// silent bypass, so the C/C++ replay paths honor `--qemu-user`/sandbox
    /// exactly like the framed path instead of spawning a bare
    /// `Command::new(harness)` (#81).
    pub fn command_wrapped(&self, input: &Path) -> Result<Command, ReplayError> {
        self.command_with(HarnessFile::Input(input))
    }

    fn command_with(&self, file: HarnessFile<'_>) -> Result<Command, ReplayError> {
        let sandbox = self.its_sandbox()?;
        let (program, args, env) = self.program();
        let mut command = match &sandbox {
            Some(sandbox) => self.sandboxed(sandbox, program, file, &[env, &self.env].concat()),
            None => {
                let mut command = Command::new(program);
                command.envs(env.iter().chain(&self.env).map(|(key, value)| (key, value)));
                if let Some(dir) = &self.current_dir {
                    command.current_dir(dir);
                }
                command
            }
        };
        command.args(args);
        if self.qemu_user.is_some() {
            command.arg(&self.harness_path);
            // A crash under the emulator must not make it dump its own
            // address space.
            crate::process::disable_core_dumps(&mut command);
        } else if self.runtime().fixed_addresses {
            crate::fixed_addresses::give(&mut command);
        }
        crate::process::dump_no_core(&mut command);
        Ok(command)
    }

    /// The command that starts `program` in the harness's sandbox, with all that
    /// the harness has there but its environment; `None` without a sandbox.
    pub fn command_in_its_sandbox(
        &self,
        program: &Path,
        file: HarnessFile<'_>,
    ) -> Result<Option<Command>, ReplayError> {
        let sandbox = self.its_sandbox()?;
        Ok(sandbox.map(|sandbox| {
            let mut command = self.sandboxed(&sandbox, program, file, &[]);
            crate::process::dump_no_core(&mut command);
            command
        }))
    }

    fn sandboxed(
        &self,
        sandbox: &Sandbox,
        program: &Path,
        file: HarnessFile<'_>,
        env: &[(String, String)],
    ) -> Command {
        let (input, events) = match file {
            HarnessFile::Input(input) => (Some(input), None),
            HarnessFile::Events(events) => (None, Some(events)),
        };
        // An emulator and its system root, or an interpreter and its driver.
        let (launcher, args, _) = self.program();
        let named = [program, launcher]
            .into_iter()
            .chain(args.iter().map(Path::new))
            .filter(|path| path.is_absolute())
            .chain(input);
        // A path without a root starts where bhf is.
        let from = input.filter(|input| input.is_relative());
        let from = from.and_then(|_| std::env::current_dir().ok());
        let read = self.extra_ro_binds.iter().cloned().chain(from);
        let mut command = sandbox.command(&Needs {
            harness: &self.harness_path,
            read: &read.chain(named.map(Path::to_path_buf)).collect::<Vec<_>>(),
            written: self.written_dirs(),
            events,
            env,
        });
        command.arg(program);
        command
    }

    /// The program that runs the harness, its arguments and its environment: an
    /// interpreter, an emulator, or the harness itself.
    fn program(&self) -> (&Path, &[String], &[(String, String)]) {
        match (&self.launch, &self.qemu_user) {
            (Some(launch), _) => (&launch.program, &launch.args, &launch.env),
            (None, Some(qemu_user)) => (&qemu_user.program, &qemu_user.args, &[]),
            (None, None) => (&self.harness_path, &[], &[]),
        }
    }

    /// The directories the harness writes to in its sandbox: those it was given,
    /// those of the maps and the log its environment names, and, when it is an
    /// interpreted lane's launcher, its own, where the lane's driver writes.
    fn written_dirs(&self) -> Vec<PathBuf> {
        let named = self.env.iter().filter(|(key, value)| {
            key.starts_with("BHF_")
                && (key.ends_with("_SHM") || key.ends_with("_LOG"))
                && value != "/dev/null"
        });
        // A script that is not trusted is no lane's launcher.
        let own = Some(&self.harness_path)
            .filter(|harness| !self.sandbox.is_for_untrusted() && is_script(harness));
        named
            .map(|(_, value)| Path::new(value))
            .chain(own.map(PathBuf::as_path))
            .filter_map(|file| Some(file.parent()?.to_path_buf()))
            .chain(self.extra_rw_binds.iter().cloned())
            .collect()
    }
}

fn is_script(file: &Path) -> bool {
    use std::io::Read;
    let mut start = [0u8; 2];
    fs::File::open(file).is_ok_and(|mut file| file.read_exact(&mut start).is_ok())
        && &start == b"#!"
}

/// Spawn a harness, retrying the two transient failures that make an `exec` of a
/// FRESHLY WRITTEN executable fail.
///
/// `ExecutableFileBusy` (`ETXTBSY`) is the real one: the kernel refuses to exec a
/// file that is still open for writing anywhere, so building — or copying — a
/// harness and immediately replaying it races the writer's descriptor being
/// closed. It is load- and filesystem-dependent, which is why it surfaced as an
/// intermittent CI failure and never locally: `replay` exiting 1 with "failed to
/// start harness ...", which reads like a broken harness rather than a race.
///
/// This is not a test-only concern. bhf BUILDS a harness and then replays it,
/// so real runs hit the same window. `WouldBlock` (`EAGAIN`) covers a transient
/// fork failure when a loaded box is briefly out of process slots.
///
/// Matched on `ErrorKind` rather than raw errno so it compiles on every target.
fn spawn_harness(command: &mut Command) -> std::io::Result<std::process::Child> {
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);
    const RETRIES: usize = 40; // ~1s total, far longer than either window lasts
    for _ in 0..RETRIES {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) => {
                if !matches!(
                    error.kind(),
                    std::io::ErrorKind::ExecutableFileBusy | std::io::ErrorKind::WouldBlock
                ) {
                    return Err(error);
                }
                std::thread::sleep(RETRY_DELAY);
            }
        }
    }
    command.spawn()
}

#[cfg(test)]
pub(crate) fn signatures_for_input(
    harness_path: &Path,
    input: &[u8],
) -> Result<Vec<Signature>, ReplayError> {
    let runner = HarnessRunner::direct(harness_path);
    signatures_for_input_with_runner(&runner, input)
}

pub(crate) fn signatures_for_input_with_runner(
    runner: &HarnessRunner,
    input: &[u8],
) -> Result<Vec<Signature>, ReplayError> {
    testcases_for_input_with_runner(runner, input).map(|testcases| computed_signatures(&testcases))
}

/// Run the harness on `input` and read back the testcases its event log
/// reports.
fn testcases_for_input_with_runner(
    runner: &HarnessRunner,
    input: &[u8],
) -> Result<Vec<event_log::Testcase>, ReplayError> {
    let events_path = TempEventFile::new();
    let mut command = runner.command_for_events(events_path.path())?;
    command
        .env("BHF_EVENTS_PATH", events_path.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // Its own process group, so the timeout below kills whatever it started.
    crate::process::isolate_process_group(&mut command);
    let harness = runner.executable_path();
    let mut child =
        spawn_harness(&mut command).map_err(|source| ReplayError::HarnessFailedToStart {
            path: harness.clone(),
            source,
        })?;
    // An interrupted bhf kills what the harness started, too.
    let mut group = crate::process::guard_process_group(&child);
    let stderr = child
        .stderr
        .take()
        .map(|pipe| Capture::start(pipe, Keep::Head(MAX_HARNESS_STDERR)));

    // The input is written on a thread so the timeout runs while it is: a
    // harness that never reads an input larger than the pipe buffer would
    // block the write. A harness that exits before reading it all is not an
    // error (its exit and stderr are evaluated below); only a genuine I/O
    // error is.
    let writer = crate::process::feed_stdin(&mut child, input.to_vec());

    // The wait kills whatever the harness left running, before the harness
    // is reaped.
    let (status, timed_out) =
        group
            .wait_then_kill(&mut child, runner.timeout)
            .map_err(|source| ReplayError::IoAt {
                path: harness.clone(),
                source,
            })?;
    let exited = Instant::now();
    let written =
        writer.and_then(|handle| crate::process::join_bounded(handle, crate::process::DRAIN_GRACE));
    let stderr = stderr
        .map(|capture| capture.finish(exited).bytes)
        .unwrap_or_default();
    if timed_out {
        return Err(ReplayError::HarnessTimedOut {
            path: harness,
            timeout: runner.timeout,
        });
    }
    if let Some(Err(source)) = written {
        return Err(ReplayError::IoAt {
            path: harness,
            source,
        });
    }
    if !status.is_some_and(|status| status.success()) {
        return Err(ReplayError::HarnessNonZeroExit {
            code: status.and_then(|status| status.code()),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        });
    }

    let event_bytes = fs::read(events_path.path()).map_err(|source| ReplayError::IoAt {
        path: events_path.path().to_path_buf(),
        source,
    })?;
    group_into_testcases(EventReader::new(event_bytes.as_slice())).map_err(|source| {
        ReplayError::EventLogAt {
            path: events_path.path().to_path_buf(),
            source,
        }
    })
}

/// Most bytes of a harness's stderr kept for an error message.
const MAX_HARNESS_STDERR: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayResult {
    Match,
    Mismatch {
        recorded: Signature,
        /// The signature of the replayed exception closest to the recorded
        /// one ([`closest_to`]); `None` when the replay raised none.
        actual: Option<Signature>,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("I/O error during replay")]
    Io(#[from] std::io::Error),
    /// An I/O error on a file the replay reads or writes, or on the harness
    /// it runs, naming that path.
    #[error("I/O error during replay on {}: {source}", path.display())]
    IoAt {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON error during replay")]
    Json(#[from] serde_json::Error),
    #[error("JSON error during replay in {}: {source}", path.display())]
    JsonAt {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("event log read error during replay")]
    EventLog(#[from] event_log::EventReadError),
    #[error("event log read error during replay in {}: {source}", path.display())]
    EventLogAt {
        path: PathBuf,
        #[source]
        source: event_log::EventReadError,
    },
    #[error(
        "harness {} did not finish within {:.1}s and was killed with every process it started",
        path.display(),
        timeout.as_secs_f64()
    )]
    HarnessTimedOut { path: PathBuf, timeout: Duration },
    #[error("missing finding.json at {}", path.display())]
    MissingFinding { path: PathBuf },
    #[error("missing testcase.bin at {}", path.display())]
    MissingTestcase { path: PathBuf },
    // The source errno is part of the message, not just the `#[source]` chain: the
    // top-level `error:` line is all a CI log shows, and "failed to start harness
    // <path>" alone cannot distinguish a missing file from a permissions problem
    // from `Text file busy`. That ambiguity is exactly what made an intermittent
    // CI failure here impossible to diagnose from the log.
    #[error("failed to start harness {}: {source}", path.display())]
    HarnessFailedToStart {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("no sandbox: {why}; --sandbox none runs the harness without one")]
    SandboxUnavailable { why: String },
    #[error("harness exited non-zero ({code:?}): {stderr}")]
    HarnessNonZeroExit { code: Option<i32>, stderr: String },
}

fn computed_signatures(testcases: &[event_log::Testcase]) -> Vec<Signature> {
    let mut signatures = Vec::new();
    for testcase in testcases {
        for (handler_index, _) in classify(testcase) {
            let Some(handler) = resolve_handler(testcase, handler_index) else {
                continue;
            };
            signatures.push(compute_signature(testcase, handler.as_ref()));
        }
    }
    signatures
}

fn temp_event_path() -> PathBuf {
    let clock_reading = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    temp_event_path_from(clock_reading)
}

/// Build the event-file path for a given clock reading.
///
/// The pid and the clock alone do not make this unique. Rust runs the tests of
/// one target as threads of a single process, so the pid is shared, and two
/// threads that read the clock inside the same tick get the same path — at
/// which point one replay reads the other's events, and whichever `TempEventFile`
/// drops first deletes the file the other is still about to read. Those are
/// exactly the two shapes this has failed as on CI: a `Mismatch` carrying the
/// other test's signature, and `Io(NotFound)`.
///
/// Clock granularity is not something to rely on here — it is far coarser on
/// some virtualized hosts than the nanosecond unit suggests, which is why this
/// reproduces on CI and effectively never on a developer box. The counter makes
/// uniqueness within the process independent of the clock entirely.
///
/// Deliberately not called a nonce: it is a filename disambiguator with no
/// secrecy or unpredictability requirement, and naming it one both overstates
/// its role and trips CodeQL's `rust/hard-coded-cryptographic-value`, which
/// treats any literal reaching a value by that name as a critical finding.
fn temp_event_path_from(clock_reading: u128) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "bhf-replay-events-{}-{clock_reading}-{sequence}.bin",
        std::process::id()
    ))
}

struct TempEventFile {
    path: PathBuf,
}

impl TempEventFile {
    fn new() -> Self {
        Self {
            path: temp_event_path(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempEventFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        computed_signatures, replay, signatures_for_input, signatures_for_input_with_runner,
        temp_event_path, temp_event_path_from, HarnessRunner, ReplayError, SandboxConfig,
    };
    use corpus::{compute_signature, Signature};
    use event_log::{HandlerEvent, Testcase, TopLevelEvent};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};

    static REPLAY_EVENT_FILE_LOCK: Mutex<()> = Mutex::new(());

    /// The arguments of an emulator may name a sysroot by a relative path, so it does not
    /// move; the harness by itself does.
    #[test]
    fn an_emulated_harness_starts_where_bhf_was_started() {
        let dir = Path::new("elsewhere");
        let args = vec!["-L".to_owned(), "./sysroot".to_owned()];
        let emulated = HarnessRunner::qemu_user("./qemu", args, "harness").with_current_dir(dir);
        assert_eq!(emulated.current_dir, None);
        assert_eq!(emulated.harness_path(), Path::new("harness"));
        let direct = HarnessRunner::direct("harness").with_current_dir(dir);
        assert_eq!(direct.current_dir, std::path::absolute(dir).ok());
        assert!(direct.harness_path().is_absolute());
    }

    #[test]
    fn computed_signatures_returns_empty_for_empty_testcases() {
        assert_eq!(computed_signatures(&[]), Vec::<Signature>::new());
    }

    #[test]
    fn computed_signatures_includes_unhandled_top_level_escape() {
        // An exception that escaped the target unhandled is a genuine fault and
        // must get a signature so a real-fault finding can be replayed/matched.
        let testcase = Testcase {
            testcase_id: 1,
            target_id: 0x42,
            target_entered: false,
            crumbs: Vec::new(),
            handlers: Vec::new(),
            raises: Vec::new(),
            top_level: Some(TopLevelEvent {
                exception_name: "CONSTRAINT_ERROR".to_owned(),
                exception_message: "escaped".to_owned(),
            }),
            end: None,
            mocks: Vec::new(),
        };

        assert_eq!(computed_signatures(&[testcase]).len(), 1);
    }

    #[test]
    fn computed_signatures_returns_some_for_handler_testcase() {
        assert_eq!(computed_signatures(&[handler_testcase()]).len(), 1);
    }

    #[test]
    fn temp_event_path_uses_replay_event_name() {
        let path = temp_event_path();

        assert!(path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("bhf-replay-events-")));
    }

    #[test]
    fn temp_event_path_is_unique_when_the_clock_does_not_advance() {
        // Pin the clock reading rather than racing threads, so this is a
        // deterministic red before the fix instead of a flaky one: two replays
        // landing in the same tick must still get separate files, or they read
        // and delete each other's events.
        let first = temp_event_path_from(1_700_000_000_000_000_000);
        let second = temp_event_path_from(1_700_000_000_000_000_000);

        assert_ne!(
            first, second,
            "two replays reading the clock in the same tick must not share an event file"
        );
    }

    #[test]
    fn concurrent_temp_event_paths_are_all_distinct() {
        // The real shape: tests of one target are threads of one process, so
        // the pid is shared and only this function keeps them apart.
        let threads = (0..16)
            .map(|_| std::thread::spawn(temp_event_path))
            .collect::<Vec<_>>();
        let paths = threads
            .into_iter()
            .map(|handle| handle.join().expect("path thread joins"))
            .collect::<std::collections::BTreeSet<_>>();

        assert_eq!(paths.len(), 16, "event paths collided across threads");
    }

    #[test]
    fn replay_pipes_testcase_bytes_to_harness_stdin() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("stdin-pipe");
        let capture_path = root.join("stdin.bin");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let testcase = b"bhf-stdin-marker\0mismatch\n".to_vec();
        let finding_dir = write_finding(&root, &testcase, canonical_signature());

        let result = replay(&finding_dir, &harness_path);

        assert!(matches!(result, Ok(super::ReplayResult::Match)));
        assert_eq!(fs::read(capture_path).unwrap(), testcase);
    }

    #[test]
    fn qemu_user_runner_wraps_harness_and_preserves_replay_contract() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("qemu-user-runner");
        let capture_path = root.join("stdin.bin");
        let qemu_log_path = root.join("qemu-argv.txt");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let qemu_path = compile_fake_qemu_user(&root, &qemu_log_path);
        let runner = HarnessRunner::qemu_user(
            qemu_path,
            vec!["-L".to_owned(), "/opt/aarch64-sysroot".to_owned()],
            harness_path.clone(),
        );
        let testcase = b"bhf-qemu-stdin-marker\n".to_vec();

        let signatures = signatures_for_input_with_runner(&runner, &testcase).unwrap();

        assert_eq!(signatures, vec![canonical_signature()]);
        assert_eq!(fs::read(capture_path).unwrap(), testcase);
        let qemu_argv = fs::read_to_string(qemu_log_path).unwrap();
        assert_eq!(
            qemu_argv,
            format!("-L\n/opt/aarch64-sysroot\n{}\n", harness_path.display())
        );
    }

    // The sandboxes are Linux's: whether one works is tried with the host's `true`.
    #[cfg(unix)]
    #[test]
    fn firejail_sandbox_runner_wraps_harness_and_preserves_replay_contract() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("firejail-sandbox-runner");
        let capture_path = root.join("stdin.bin");
        let sandbox_log_path = root.join("sandbox-argv.txt");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let firejail_path = compile_fake_sandbox_wrapper(&root, &sandbox_log_path);
        let runner = HarnessRunner::direct(harness_path.clone())
            .with_sandbox(SandboxConfig::firejail(firejail_path))
            .with_env([(
                "LD_PRELOAD".to_owned(),
                "/opt/bhf/libbhf_runtrace.so".to_owned(),
            )]);
        let testcase = b"bhf-sandbox-stdin-marker\n".to_vec();

        let signatures = signatures_for_input_with_runner(&runner, &testcase).unwrap();

        assert_eq!(signatures, vec![canonical_signature()]);
        assert_eq!(fs::read(capture_path).unwrap(), testcase);
        let sandbox_argv = fs::read_to_string(sandbox_log_path).unwrap();
        assert!(sandbox_argv.contains("--net=none\n"));
        assert!(sandbox_argv.contains("--deterministic-exit-code\n"));
        assert!(sandbox_argv.contains("--env=LD_PRELOAD=/opt/bhf/libbhf_runtrace.so\n"));
        assert!(sandbox_argv.contains("--\n"));
        assert!(sandbox_argv.contains(&format!("{}\n", harness_path.display())));
    }

    /// A firejail that does not know `--deterministic-exit-code` (before
    /// 0.9.66) stops at it: the harness then runs without the option. The
    /// stand-in is a shell script, so the test is for hosts that run one.
    #[cfg(unix)]
    #[test]
    fn a_firejail_without_the_exit_status_option_is_not_given_it() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("firejail-old");
        let capture_path = root.join("stdin.bin");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let log_path = root.join("sandbox-argv.txt");
        let old_firejail = stand_in_firejail(
            &root,
            "old_firejail",
            "--deterministic-exit-code",
            &log_path,
        );
        let runner = HarnessRunner::direct(harness_path.clone())
            .with_sandbox(SandboxConfig::firejail(old_firejail));
        let testcase = b"bhf-old-firejail-marker\n".to_vec();

        let signatures = signatures_for_input_with_runner(&runner, &testcase).unwrap();

        assert_eq!(signatures, vec![canonical_signature()]);
        assert_eq!(fs::read(capture_path).unwrap(), testcase);
        let sandbox_argv = fs::read_to_string(log_path).unwrap();
        assert!(sandbox_argv.contains("--net=none\n"), "{sandbox_argv}");
        assert!(
            !sandbox_argv.contains("--deterministic-exit-code"),
            "{sandbox_argv}"
        );
    }

    /// A stand-in for firejail: it stops at the option `refused`, as firejail
    /// does at one it does not know, and otherwise logs its arguments and runs
    /// what follows `--`.
    #[cfg(unix)]
    fn stand_in_firejail(root: &Path, name: &str, refused: &str, log: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = root.join(name);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\nfor arg in \"$@\"; do\n  [ \"$arg\" = '{refused}' ] && exit 1\ndone\n\
                 printf '%s\\n' \"$@\" > '{}'\n\
                 while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Firejail's filter lets through what the harness's sanitizer's runtime asks
    /// of the kernel, and no more: the call that fixes the addresses for one with
    /// a shadow memory, whose start is fixed too, and ptrace(2) for one that looks
    /// for leaks. Any other harness keeps the default filter, and so does every
    /// one under a firejail that does not take the option.
    #[cfg(target_os = "linux")]
    #[test]
    fn firejail_lets_a_harness_do_what_its_sanitizer_needs() {
        const FIXED: &str = "--seccomp=!personality";
        const TRACED: &str = "--allow-debuggers";
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("firejail-runtimes");
        let log = root.join("sandbox-argv.txt");
        let plain = compile_stdin_capture_harness(&root, &root.join("stdin.bin"));
        // What follows an ELF file's sections is not loaded.
        let holding = |name: &str| {
            let harness = root.join(name);
            fs::copy(&plain, &harness).unwrap();
            fs::OpenOptions::new()
                .append(true)
                .open(&harness)
                .and_then(|mut file| {
                    std::io::Write::write_all(&mut file, format!("\0{name}\0").as_bytes())
                })
                .unwrap();
            harness
        };
        let (shadowed, leaking) = (holding("__tsan_init"), holding("__asan_init"));
        let current = stand_in_firejail(&root, "firejail", "none", &log);
        let without_fixed = stand_in_firejail(&root, "firejail-1", FIXED, &log);
        let without_traced = stand_in_firejail(&root, "firejail-2", TRACED, &log);
        for (firejail, harness, before_harness) in [
            (&current, &plain, "--"),
            (
                &current,
                &shadowed,
                "--seccomp=!personality\n--\nsetarch\n-R",
            ),
            (&current, &leaking, "--allow-debuggers\n--"),
            (&without_fixed, &shadowed, "--"),
            (&without_fixed, &leaking, "--allow-debuggers\n--"),
            (&without_traced, &leaking, "--"),
        ] {
            let runner =
                HarnessRunner::direct(harness).with_sandbox(SandboxConfig::firejail(firejail));
            signatures_for_input_with_runner(&runner, b"x").unwrap();
            let argv = fs::read_to_string(&log).unwrap();
            let end = format!("{before_harness}\n{}\n", harness.display());
            assert!(argv.ends_with(&end), "{argv}");
            let options = argv.matches(FIXED).count() + argv.matches(TRACED).count();
            assert_eq!(options, usize::from(before_harness != "--"), "{argv}");
        }
    }

    /// A sandbox that does not work here (a container can keep bubblewrap from
    /// its namespaces) is done without where the first that works was to be
    /// used, and the reason is there to be said. Asked for by name, or strictly,
    /// it is an error that has the reason.
    #[cfg(unix)]
    #[test]
    fn a_sandbox_that_does_not_work_is_done_without_only_when_any_would_do() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("bwrap-broken");
        let capture_path = root.join("stdin.bin");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let broken = root.join("bwrap");
        fs::write(
            &broken,
            "#!/bin/sh\necho 'bwrap: setting up uid map: Permission denied' >&2\nexit 1\n",
        )
        .unwrap();
        make_executable(&broken);
        let with = |sandbox: SandboxConfig| {
            let runner = HarnessRunner::direct(&harness_path).with_sandbox(sandbox);
            let signatures = signatures_for_input_with_runner(&runner, b"marker");
            (runner, signatures)
        };

        let (runner, signatures) = with(SandboxConfig::auto_with(&broken));
        assert_eq!(signatures.unwrap(), vec![canonical_signature()]);
        assert_eq!(fs::read(capture_path).unwrap(), b"marker");
        assert_eq!(runner.sandbox_metadata().mode, "none");
        let why = runner.without_sandbox().unwrap().unwrap();
        assert!(why.contains("uid map: Permission denied"), "{why}");
        assert!(why.contains(&broken.display().to_string()), "{why}");

        for needed in [
            SandboxConfig::auto_with(&broken).with_strict(true),
            SandboxConfig::bubblewrap(&broken),
            SandboxConfig::firejail(&broken),
        ] {
            let (runner, signatures) = with(needed);
            let error = signatures.unwrap_err();
            assert!(
                matches!(&error, ReplayError::SandboxUnavailable { why } if why.contains("uid map")),
                "{error}"
            );
            assert!(runner.without_sandbox().is_err());
        }
    }

    #[cfg(unix)]
    fn make_executable(file: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(file, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // bubblewrap is Linux's: the sandbox probe runs the host's `true` inside.
    #[cfg(unix)]
    #[test]
    fn bubblewrap_drops_unshare_net_when_netns_denied() {
        // Regression: when only the network namespace is denied (loopback
        // config fails) but filesystem isolation works, keep the sandbox and
        // drop --unshare-net rather than abandoning containment entirely.
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("bwrap-fs-only");
        let capture_path = root.join("stdin.bin");
        let log_path = root.join("bwrap-argv.txt");
        let harness_path = compile_stdin_capture_harness(&root, &capture_path);
        let fake = compile_fake_bwrap(&root, "fake_bwrap_fsonly", true, &log_path);
        let runner = HarnessRunner::direct(harness_path.clone())
            .with_sandbox(SandboxConfig::bubblewrap(fake));
        let testcase = b"bhf-fs-only-marker\n".to_vec();

        let signatures = signatures_for_input_with_runner(&runner, &testcase).unwrap();

        assert_eq!(signatures, vec![canonical_signature()]);
        assert_eq!(fs::read(capture_path).unwrap(), testcase);
        // The harness DID run through the wrapper (FS isolation retained)...
        let argv = fs::read_to_string(&log_path).unwrap();
        let harness_arg = harness_path.to_str().unwrap();
        assert!(
            argv.lines().any(|line| line == harness_arg),
            "harness must be wrapped; argv:\n{argv}"
        );
        // ...but the wrapped invocation dropped the unworkable net unshare.
        assert!(
            !argv.lines().any(|line| line == "--unshare-net"),
            "wrapped run must drop --unshare-net; argv:\n{argv}"
        );
    }

    #[test]
    fn a_sandbox_tool_that_is_not_there_is_named() {
        let (_root_guard, root) = temp_dir("missing-sandbox");
        let missing = root.join("missing-firejail");
        let runner = HarnessRunner::direct(root.join("harness"))
            .with_sandbox(SandboxConfig::firejail(&missing));

        let error = signatures_for_input_with_runner(&runner, b"candidate").unwrap_err();

        let named = format!("no sandbox: {} is not installed", missing.display());
        assert!(error.to_string().starts_with(&named), "{error}");
    }

    #[test]
    fn signatures_for_input_removes_event_file_on_nonzero_exit() {
        let _guard = replay_event_file_lock();
        let (_root_guard, root) = temp_dir("event-cleanup");
        let harness_path = compile_nonzero_event_harness(&root);
        let before = replay_event_files();

        let error = signatures_for_input(&harness_path, b"candidate").unwrap_err();

        assert!(matches!(error, ReplayError::HarnessNonZeroExit { .. }));
        assert_eq!(replay_event_files(), before);
    }

    fn canonical_signature() -> Signature {
        let testcase = handler_testcase();
        compute_signature(&testcase, &testcase.handlers[0])
    }

    fn write_finding(root: &Path, input: &[u8], signature: Signature) -> PathBuf {
        let finding_dir = root.join("findings/F-0000-test");
        fs::create_dir_all(&finding_dir).unwrap();
        fs::write(finding_dir.join("testcase.bin"), input).unwrap();
        fs::write(
            finding_dir.join("finding.json"),
            serde_json::to_vec(&serde_json::json!({ "signature": signature })).unwrap(),
        )
        .unwrap();
        finding_dir
    }

    fn compile_stdin_capture_harness(root: &Path, capture_path: &Path) -> PathBuf {
        let source_path = root.join("stdin_capture_harness.rs");
        let harness_path = root.join("stdin_capture_harness");
        let capture_literal = serde_json::to_string(capture_path.to_str().unwrap()).unwrap();
        fs::write(
            &source_path,
            format!(
                r#"
use std::io::Read;

fn main() -> std::io::Result<()> {{
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input)?;
    std::fs::write({capture_literal}, input)?;
    let event_path = std::env::var("BHF_EVENTS_PATH").map_err(std::io::Error::other)?;
    let mut bytes = Vec::new();
    push_begin(&mut bytes, 1);
    push_target(&mut bytes, 0x42);
    push_crumb(&mut bytes, 1);
    push_handler(&mut bytes);
    push_end(&mut bytes, 0);
    std::fs::write(event_path, bytes)
}}

fn push_begin(bytes: &mut Vec<u8>, testcase_id: u64) {{
    bytes.push(1);
    bytes.extend_from_slice(&testcase_id.to_le_bytes());
}}

fn push_end(bytes: &mut Vec<u8>, result_class: u8) {{
    bytes.push(2);
    bytes.push(result_class);
}}

fn push_crumb(bytes: &mut Vec<u8>, id: u32) {{
    bytes.push(3);
    bytes.extend_from_slice(&id.to_le_bytes());
}}

fn push_target(bytes: &mut Vec<u8>, id: u32) {{
    bytes.push(4);
    bytes.extend_from_slice(&id.to_le_bytes());
}}

fn push_handler(bytes: &mut Vec<u8>) {{
    bytes.push(5);
    push_string(bytes, "CONSTRAINT_ERROR");
    push_string(bytes, "bad input");
    push_string(bytes, "pkg.adb");
    bytes.extend_from_slice(&9_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&0x42_u32.to_le_bytes());
    bytes.extend_from_slice(&1_u64.to_le_bytes());
}}

fn push_string(bytes: &mut Vec<u8>, value: &str) {{
    bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
    bytes.extend_from_slice(value.as_bytes());
}}
"#
            ),
        )
        .unwrap();
        let output = Command::new("rustc")
            .arg(&source_path)
            .arg("-o")
            .arg(&harness_path)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "rustc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        harness_path
    }

    fn compile_fake_qemu_user(root: &Path, qemu_log_path: &Path) -> PathBuf {
        let source_path = root.join("fake_qemu_user.rs");
        let qemu_path = root.join("fake_qemu_user");
        let log_literal = serde_json::to_string(qemu_log_path.to_str().unwrap()).unwrap();
        fs::write(
            &source_path,
            format!(
                r#"
fn main() -> std::io::Result<()> {{
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    std::fs::write({log_literal}, format!("{{}}\n", args.join("\n")))?;
    let Some(harness_path) = args.last() else {{
        std::process::exit(125);
    }};
    let status = std::process::Command::new(harness_path)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()?;
    std::process::exit(status.code().unwrap_or(1));
}}
"#
            ),
        )
        .unwrap();
        let output = Command::new("rustc")
            .arg(&source_path)
            .arg("-o")
            .arg(&qemu_path)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "rustc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        qemu_path
    }

    #[cfg(unix)]
    fn compile_fake_sandbox_wrapper(root: &Path, log_path: &Path) -> PathBuf {
        let source_path = root.join("fake_sandbox.rs");
        let sandbox_path = root.join("fake_firejail");
        let log_literal = serde_json::to_string(log_path.to_str().unwrap()).unwrap();
        fs::write(
            &source_path,
            format!(
                r#"
fn main() -> std::io::Result<()> {{
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    std::fs::write({log_literal}, format!("{{}}\n", args.join("\n")))?;
    let Some(separator) = args.iter().position(|arg| arg == "--") else {{
        std::process::exit(125);
    }};
    let command = args.get(separator + 1).cloned().unwrap_or_default();
    let command_args = &args[(separator + 2)..];
    let status = std::process::Command::new(command)
        .args(command_args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()?;
    std::process::exit(status.code().unwrap_or(1));
}}
"#
            ),
        )
        .unwrap();
        let output = Command::new("rustc")
            .arg(&source_path)
            .arg("-o")
            .arg(&sandbox_path)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "rustc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        sandbox_path
    }

    /// Compile a stand-in `bwrap` that models an environment-restricted real
    /// one: `always_fail` simulates denied user namespaces (installed but
    /// non-functional); `fail_on_unshare_net` simulates a denied network
    /// namespace (loopback config). On the success path it logs its argv and
    /// execs the command after `--`, like real bwrap.
    #[cfg(unix)]
    fn compile_fake_bwrap(
        root: &Path,
        name: &str,
        fail_on_unshare_net: bool,
        log_path: &Path,
    ) -> PathBuf {
        let source_path = root.join(format!("{name}.rs"));
        let bin_path = root.join(name);
        let log_literal = serde_json::to_string(log_path.to_str().unwrap()).unwrap();
        fs::write(
            &source_path,
            format!(
                r#"
fn main() -> std::io::Result<()> {{
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if {fail_on_unshare_net} && args.iter().any(|arg| arg == "--unshare-net") {{
        std::process::exit(1);
    }}
    std::fs::write({log_literal}, format!("{{}}\n", args.join("\n")))?;
    let Some(separator) = args.iter().position(|arg| arg == "--") else {{
        std::process::exit(125);
    }};
    let command = args.get(separator + 1).cloned().unwrap_or_default();
    let command_args = &args[(separator + 2)..];
    let status = std::process::Command::new(command)
        .args(command_args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()?;
    std::process::exit(status.code().unwrap_or(1));
}}
"#
            ),
        )
        .unwrap();
        let output = Command::new("rustc")
            .arg(&source_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "rustc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        bin_path
    }

    fn compile_nonzero_event_harness(root: &Path) -> PathBuf {
        let source_path = root.join("nonzero_event_harness.rs");
        let harness_path = root.join("nonzero_event_harness");
        fs::write(
            &source_path,
            r#"
use std::io::Read;

fn main() -> std::io::Result<()> {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input)?;
    let event_path = std::env::var("BHF_EVENTS_PATH").map_err(std::io::Error::other)?;
    std::fs::write(event_path, b"partial-event-log")?;
    std::process::exit(2);
}
"#,
        )
        .unwrap();
        let output = Command::new("rustc")
            .arg(&source_path)
            .arg("-o")
            .arg(&harness_path)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "rustc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        harness_path
    }

    fn replay_event_file_lock() -> MutexGuard<'static, ()> {
        REPLAY_EVENT_FILE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn replay_event_files() -> Vec<PathBuf> {
        let prefix = format!("bhf-replay-events-{}-", std::process::id());
        let mut paths = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }

    fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp
            .path()
            .join(format!("bhf-replay-unit-{name}-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        (dir_tmp, dir)
    }

    #[cfg(unix)]
    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("harness.sh");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// An error reading a file names that file: an unparsable finding.json,
    /// and the event log a harness that exited without writing it left.
    #[cfg(unix)]
    #[test]
    fn replay_errors_name_the_file_they_failed_on() {
        let (_dir_guard, dir) = temp_dir("io-at");
        let finding = dir.join("finding");
        fs::create_dir_all(&finding).unwrap();
        fs::write(finding.join("finding.json"), b"{not json").unwrap();
        fs::write(finding.join("testcase.bin"), b"x").unwrap();
        let harness = script(&dir, "cat >/dev/null\nexit 0");
        let error = replay(&finding, &harness).unwrap_err().to_string();
        assert!(
            error.contains(&finding.join("finding.json").display().to_string()),
            "{error}"
        );

        let _guard = replay_event_file_lock();
        let error = signatures_for_input(&harness, b"x").unwrap_err();
        let text = error.to_string();
        assert!(matches!(error, ReplayError::IoAt { .. }), "{error:?}");
        assert!(text.contains("bhf-replay-events-"), "{text}");
        assert!(text.contains(".bin"), "{text}");
    }

    /// A harness that does not finish is killed after the runner's timeout,
    /// with every process it started.
    #[cfg(unix)]
    #[test]
    fn a_harness_run_is_killed_after_the_timeout() {
        let (_dir_guard, dir) = temp_dir("timeout");
        let harness = script(&dir, "sleep 30 & sleep 30");
        let runner =
            HarnessRunner::direct(&harness).with_timeout(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        let error = signatures_for_input_with_runner(&runner, b"x").unwrap_err();
        assert!(
            matches!(error, ReplayError::HarnessTimedOut { .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains(&harness.display().to_string()));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// A harness that never reads its input is still killed after the
    /// timeout when the input is larger than the pipe buffer.
    #[cfg(unix)]
    #[test]
    fn a_harness_that_ignores_a_large_input_is_killed_after_the_timeout() {
        let (_dir_guard, dir) = temp_dir("timeout-large-input");
        let harness = script(&dir, "exec sleep 30");
        let runner =
            HarnessRunner::direct(&harness).with_timeout(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        let error = signatures_for_input_with_runner(&runner, &vec![0u8; 1 << 20]).unwrap_err();
        assert!(
            matches!(error, ReplayError::HarnessTimedOut { .. }),
            "{error:?}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    fn handler_testcase() -> Testcase {
        Testcase {
            testcase_id: 1,
            target_id: 0x42,
            target_entered: false,
            crumbs: vec![1],
            handlers: vec![HandlerEvent {
                sequence_index: 3,
                exception_name: "CONSTRAINT_ERROR".to_owned(),
                exception_message: "bad input".to_owned(),
                handler_file: "pkg.adb".to_owned(),
                handler_line: 9,
                last_breadcrumb: 1,
                target_id: 0x42,
                testcase_id: 1,
            }],
            raises: Vec::new(),
            top_level: None,
            end: None,
            mocks: Vec::new(),
        }
    }
}
