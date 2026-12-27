// SPDX-License-Identifier: Apache-2.0

//! The sandbox the target of `bhf binary fuzz` runs in.
//!
//! The target is a binary from somewhere, so it is not trusted: a sandbox that
//! does not cut off all of what [`SandboxConfig::for_untrusted`] names is none,
//! and without one there is no run. What the target can write to is one
//! directory ([`super::target_dir`]), and what bhf reads or writes there itself
//! it takes for the target's.

use super::*;
use replay_min::{HarnessRunner, Launch};

/// The sandbox `mode` asks for.
pub(super) fn config(mode: SandboxModeArg, tool: Option<PathBuf>) -> SandboxConfig {
    let config = crate::runner::sandbox_config(mode, tool, false);
    if config.is_none() {
        config
    } else {
        config.for_untrusted()
    }
}

/// The `--sandbox` that names the sandbox of `metadata`.
pub(super) fn mode_of(metadata: &SandboxMetadata) -> SandboxModeArg {
    match metadata.mode.as_str() {
        "firejail" => SandboxModeArg::Firejail,
        "bubblewrap" => SandboxModeArg::Bubblewrap,
        _ => SandboxModeArg::None,
    }
}

/// What a replay says of the sandbox it ran in.
pub(super) fn detail(metadata: &SandboxMetadata) -> Option<crate::replay::Detail> {
    (metadata.mode != "none").then(|| crate::replay::Detail::new("sandbox", metadata.mode.as_str()))
}

/// The sandbox a replay or a minimization is asked to use, in place of the one
/// that the finding records.
#[derive(Debug, Clone, Default)]
pub(crate) struct SandboxChoice {
    pub(crate) mode: Option<SandboxModeArg>,
    pub(crate) tool: Option<PathBuf>,
}

impl SandboxChoice {
    pub(super) fn config(self, finding: &Value) -> anyhow::Result<SandboxConfig> {
        let recorded = finding
            .pointer("/command/sandbox")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let mode = match self.mode {
            Some(mode) => mode,
            None => SandboxModeArg::from_str(recorded, true).map_err(|_| {
                anyhow!(
                    "the finding was found in a sandbox this bhf does not know ({recorded:?}); \
                     name one with --sandbox"
                )
            })?,
        };
        Ok(config(mode, self.tool))
    }
}

impl TargetInvocation {
    /// The sandbox every run is made in. An error when the one that is wanted
    /// does not work on this host, or not with the runner.
    pub(super) fn its_sandbox(&self) -> anyhow::Result<SandboxMetadata> {
        let runner = HarnessRunner::direct(&self.binary).with_sandbox(self.sandbox.clone());
        if self.sandbox.is_none() {
            return Ok(runner.sandbox_metadata());
        }
        if let Some(wine) = self.runner.as_deref().filter(|runner| {
            // It writes to its prefix, in the home directory, all the time.
            crate::runner::is_wine_program(Path::new(runner))
        }) {
            return Err(anyhow!(
                "--sandbox does not work with the runner {wine}: Wine writes to its prefix, \
                 which the sandbox keeps it from; run an untrusted Windows binary in an isolated \
                 VM, with --sandbox none"
            ));
        }
        runner.without_sandbox().map_err(|error| {
            anyhow!("the target is not run, since there is no sandbox for it: {error}")
        })?;
        Ok(runner.sandbox_metadata())
    }

    /// The runner of `program` with `args` and `env` in the target's sandbox,
    /// which writes to `written` only.
    fn in_its_sandbox(
        &self,
        program: PathBuf,
        args: Vec<String>,
        env: Vec<(String, String)>,
        written: &Path,
    ) -> anyhow::Result<HarnessRunner> {
        // A path in `/tmp` that an option or a variable names is not there
        // otherwise, nor are those that start where bhf is.
        let options = args.iter().filter_map(|arg| Some(arg.split_once('=')?.1));
        let named: Vec<PathBuf> = options
            .chain(env.iter().map(|(_, value)| value.as_str()))
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.exists())
            .chain([std::env::current_dir()?])
            .collect();
        let launch = Launch { program, args, env };
        Ok(HarnessRunner::launched(absolute(&self.binary)?, launch)
            .with_sandbox(self.sandbox.clone())
            .with_ro_binds(named)
            .with_rw_binds([absolute(written)?]))
    }

    /// The command that runs `afl_fuzz` with `args` and `env` in the target's
    /// sandbox: with the target, which it starts, it writes to `written` only.
    pub(super) fn afl_in_its_sandbox(
        &self,
        afl_fuzz: &Path,
        args: &[String],
        env: Vec<(String, String)>,
        written: &Path,
    ) -> anyhow::Result<Command> {
        let runner = self.in_its_sandbox(absolute(afl_fuzz)?, args.to_vec(), env, written)?;
        runner
            .command_wrapped(&absolute(written)?)
            .map_err(|error| anyhow!("{error}"))
    }
}

/// `path`, from the root.
pub(super) fn absolute(path: &Path) -> anyhow::Result<PathBuf> {
    std::path::absolute(path).with_context(|| format!("find {}", path.display()))
}

/// [`super::run_binary_once`] in the sandbox of `inv`.
#[cfg(unix)]
pub(super) fn run_binary_once(
    inv: &TargetInvocation,
    mode: BinaryInputMode,
    input: &[u8],
    env: &BTreeMap<String, String>,
    timeout: Duration,
    tmp_dir: &Path,
    oracle: Option<(&RuntimeOracles, &Path)>,
) -> anyhow::Result<BinaryRun> {
    let tmp_dir = absolute(tmp_dir)?;
    // The target reads it, and cannot write to the directory it is in.
    let input_file = tmp_dir.join(format!("input-{}.bin", nonce()));
    fs::write(&input_file, input).with_context(|| format!("write {}", input_file.display()))?;
    let _input_file = crate::fuzz::RemovedOnDrop(&input_file);
    let on_stdin = mode == BinaryInputMode::Stdin;

    let inv = TargetInvocation {
        binary: absolute(&inv.binary)?,
        ..inv.clone()
    };
    let (program, args) = inv.command_for((!on_stdin).then_some(input_file.as_path()));
    let mut env: Vec<(String, String)> = env.clone().into_iter().collect();
    if let Some((oracles, log)) = oracle {
        let log = absolute(log)?;
        write_new(&log, b"").with_context(|| format!("write {}", log.display()))?;
        env.extend(oracles.target_env(&log));
    }
    let mut runner = inv.in_its_sandbox(program, args, env, &target_dir(&tmp_dir)?)?;
    if oracle.is_some() {
        runner = runner.with_ro_binds(crate::auto::shim_path::locate());
    }
    let run = crate::fuzz::ProgramRun {
        runner,
        input: &input_file,
        on_stdin,
        tells_shim: oracle.is_some(),
        dir: &std::env::current_dir()?,
        timeout,
    };
    let (output, timed_out) = crate::fuzz::run_in_its_sandbox(run).map_err(|why| anyhow!(why))?;

    let exit_code = output.status.code();
    let signal = termination_signal(&output.status);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let input_path = (!on_stdin).then(|| input_file.to_string_lossy());
    let signature = crash_signature(timed_out, signal, exit_code, &stderr, input_path.as_deref());
    let mut oracle_events = match oracle {
        Some((_, log)) => crate::auto::runtrace::parse_untrusted_log(log).unwrap_or_default(),
        None => Vec::new(),
    };
    crate::auto::runtrace::dedupe_in_place(&mut oracle_events);
    Ok(BinaryRun {
        exit_code,
        signal,
        timeout: timed_out,
        stderr,
        signature,
        oracle_events,
    })
}

/// There is no sandbox elsewhere, which [`TargetInvocation::its_sandbox`] has
/// said already.
#[cfg(not(unix))]
pub(super) fn run_binary_once(
    _inv: &TargetInvocation,
    _mode: BinaryInputMode,
    _input: &[u8],
    _env: &BTreeMap<String, String>,
    _timeout: Duration,
    _tmp_dir: &Path,
    _oracle: Option<(&RuntimeOracles, &Path)>,
) -> anyhow::Result<BinaryRun> {
    Err(anyhow!("there is no sandbox on this platform"))
}
