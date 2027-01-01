// SPDX-License-Identifier: Apache-2.0

use crate::crash_identity;
use crate::finding_arg::resolve_finding_arg;
use crate::protocol_detect::{Detection, HarnessProtocol, ProtocolBasis};
use crate::runner::{engine_for, harness_runner_for, HarnessEngine, SandboxModeArg};
use replay_min::capture::{Capture, Keep};
use replay_min::HarnessRunner;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A short, truthful description of the backend a C/C++ replay actually used, so
/// a reproduced finding records whether it ran under qemu-user and/or a sandbox
/// rather than leaving that implicit (#81).
fn replay_backend(runner: &HarnessRunner) -> String {
    let mut parts = vec![if runner.qemu_prefix().is_some() {
        "qemu-user".to_owned()
    } else {
        "native".to_owned()
    }];
    let sandbox = runner.sandbox_metadata();
    if sandbox.mode != "none" {
        parts.push(format!("sandbox={}", sandbox.mode));
    }
    format!("replay ({})", parts.join(", "))
}

#[derive(Debug, clap::Args)]
pub struct ReplayArgs {
    /// Finding directory, or finding ID under bhf_work/results/findings.
    #[arg(
        value_name = "FINDING_DIR",
        required_unless_present = "finding",
        conflicts_with = "finding"
    )]
    pub finding_dir: Option<PathBuf>,

    /// Finding directory, or finding ID under bhf_work/results/findings.
    #[arg(long, value_name = "ID_OR_DIR")]
    pub finding: Option<PathBuf>,

    /// Harness binary path. Without it, bhf finds the harness from the
    /// finding's recorded `fixture_path` (relative to the work dir holding the
    /// finding first) or `harness_id`
    /// (`<work>/{harnesses,auto,generated_harnesses,build}/<harness_id>/main`).
    /// Every replay writes its
    /// raw output to `<finding>/replay.log`; a replay of another harness than
    /// the finding's own (another build's sha256, or another file when no
    /// build is recorded) that does not MATCH writes
    /// `<finding>/replay-other-harness.log` instead. For a `bhf binary
    /// rehost` finding it is the firmware image to run in place of the one
    /// the finding records.
    #[arg(long)]
    pub harness: Option<PathBuf>,

    /// qemu-user executable for ELF-Linux cross-target replay. Default: the
    /// emulator recorded beside the harness (`bhf_runner.json`, written by a
    /// cross build); a harness built for another architecture with neither is
    /// refused.
    #[arg(long, value_name = "QEMU")]
    pub qemu_user: Option<PathBuf>,

    /// Extra argument passed to qemu-user before the harness path.
    #[arg(
        long = "qemu-arg",
        value_name = "ARG",
        allow_hyphen_values = true,
        requires = "qemu_user"
    )]
    pub qemu_args: Vec<String>,

    /// Sandbox the harness runs in. `auto`, the default, uses bubblewrap, else
    /// firejail, and runs without one, which it says, when neither works on this
    /// host. A `bhf binary fuzz` finding runs in the sandbox it was found in
    /// unless this names another, and never without the one that is asked for.
    #[arg(long, value_enum)]
    pub sandbox: Option<SandboxModeArg>,

    /// The firejail or bubblewrap executable to use: with `auto`, the one it is
    /// by its name.
    #[arg(long, value_name = "PATH", requires = "sandbox")]
    pub sandbox_tool: Option<PathBuf>,

    /// Fail when `auto` finds no sandbox that works, in place of running without
    /// one. A sandbox that is named always has to work.
    #[arg(long)]
    pub sandbox_strict: bool,

    /// Replay an on-target transport finding against `HOST:PORT` in place of
    /// the endpoint it records. Applies to agent:tcp and gdb transport
    /// findings; ignored for host harness findings.
    #[arg(long = "transport-endpoint", value_name = "HOST:PORT")]
    pub transport_endpoint: Option<String>,

    /// Re-drive an on-target transport finding's input N times, each from
    /// the transport's reset, and report how many reproduced it: a finding
    /// some runs reproduce and others do not is reported as `MISMATCH
    /// nondeterministic, K of N` (exit 3). Applies to transport findings.
    #[arg(
        long = "stability-runs",
        value_name = "N",
        default_value_t = 1,
        value_parser = clap::value_parser!(u16).range(1..=1000)
    )]
    pub stability_runs: u16,

    /// Print the result as one `bhf.replay.v1` JSON document on stdout instead
    /// of the MATCH/MISMATCH/UNVERIFIED line and summary, for every kind of
    /// finding. Exit codes are unchanged (0 MATCH, 3 MISMATCH, 4 UNVERIFIED,
    /// 1 error).
    #[arg(long)]
    pub json: bool,

    /// Also print the harness's own output (the raw sanitizer report, or a
    /// binary target's stderr) after the summary. Session, collector and
    /// transport replays run no local harness, and an Ada harness reports
    /// through its event log, so they have none to print.
    #[arg(long = "show-output")]
    pub show_output: bool,

    /// Also print the value each harness parameter was decoded to: run a
    /// generated C/C++ harness with BHF_TRACE_ARGS=1 and show its BHF_ARG lines
    /// as a table (name, type, the testcase bytes it came from, value or buffer
    /// length, allocation size and a hex preview, and an output's value after
    /// the call). With --json they are the `arguments` array.
    #[arg(long = "show-args")]
    pub show_args: bool,

    /// Also re-run the testcase under a debugger in batch mode (gdb, lldb, or
    /// cdb on Windows; with no value, the first one found, cdb first on
    /// Windows): break at the harness's target function (the finding's
    /// recorded sink for a harness whose metadata names none), print its
    /// arguments (`info args`) and full stack (`bt full`), then continue to the crash
    /// and print the full stack again. AddressSanitizer leaves the fault to
    /// the debugger (`handle_segv=0`) and aborts after a report; leak checks
    /// are off. The harness gets the replay's environment (runtime mode,
    /// injected variables, the runtrace shim for it alone). C/C++ harness
    /// replays only, run natively and without a sandbox: not with
    /// --qemu-user, --sandbox firejail|bubblewrap or --sandbox-strict.
    #[arg(
        long,
        value_name = "gdb|lldb|cdb",
        num_args = 0..=1,
        default_missing_value = "auto"
    )]
    pub debugger: Option<String>,
}

/// How the replay result is printed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OutputMode {
    pub(crate) json: bool,
    pub(crate) show_output: bool,
    pub(crate) show_args: bool,
}

/// How long one replayed execution may run before it is killed.
pub(crate) const REPLAY_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of harness stdout / stderr kept from one replay.
const MAX_CAPTURED_OUTPUT: usize = 4 * 1024 * 1024;
/// Crash-stack frames shown in the summary.
const SUMMARY_FRAMES: usize = 6;

pub fn run(args: ReplayArgs) -> i32 {
    let finding_dir = resolve_finding_arg(args.finding_dir, args.finding);
    let output = OutputMode {
        json: args.json,
        show_output: args.show_output,
        show_args: args.show_args,
    };
    if let Some(error) = crate::finding_arg::missing_finding(&finding_dir) {
        return report_error(&output, &finding_dir, &error);
    }
    // A requested debugger must exist before anything runs.
    let debugger = match args.debugger.as_deref() {
        None => None,
        Some(choice) => match resolve_debugger(
            choice,
            args.qemu_user.is_some(),
            args.sandbox_strict
                || matches!(
                    args.sandbox,
                    Some(SandboxModeArg::Firejail | SandboxModeArg::Bubblewrap)
                ),
        ) {
            Ok(debugger) => Some(debugger),
            Err(error) => return report_error(&output, &finding_dir, &error),
        },
    };
    let lane_debugger_error = |output: &OutputMode| {
        report_error(
            output,
            &finding_dir,
            "--debugger applies to replays of a C/C++ harness; this finding replays through \
             another lane",
        )
    };
    // HDF-7: a finding carrying a session artifact replays by re-driving the
    // recorded multi-message session against a freshly reset transport (which
    // re-captures a fresh handle), not by re-running a harness binary.
    if crate::session_fuzz::is_session_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let lane = crate::session_fuzz::replay_session_outcome(&finding_dir);
        return finish_lane(&finding_dir, lane, output);
    }
    // #60: a collector-sourced semantic finding reproduces deterministically from
    // its stored CollectorSession evidence (re-evaluating the oracle registry and
    // surfacing the attributing event + process tree), not from a harness re-run,
    // so it dispatches before any harness resolution.
    if crate::collector_run::is_collector_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let lane = crate::collector_run::replay_collector_outcome(&finding_dir);
        return finish_lane(&finding_dir, lane, output);
    }
    // #80: an on-target transport finding replays by re-driving its recorded
    // input through the SAME transport (rebuilt from its persisted profile,
    // endpoint relocatable), checking the fault identity — never by resolving a
    // host harness, which would not be equivalent assurance.
    if crate::transport_replay::is_transport_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let lane = crate::transport_replay::replay_transport_outcome(
            &finding_dir,
            args.transport_endpoint.as_deref(),
            usize::from(args.stability_runs),
        );
        return finish_lane(&finding_dir, lane, output);
    }
    // A rehosted-firmware finding replays its testcase through the emulator
    // and machine setup it records; `--harness` names another image to run.
    if crate::binary_rehost::is_rehost_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let lane =
            crate::binary_rehost::replay_rehost_outcome(&finding_dir, args.harness.as_deref());
        return finish_lane(&finding_dir, lane, output);
    }
    // A kernel crash ran in a kernel, not a harness: say what replays it.
    if let Some(refusal) = crate::kernel::harness_command_refusal("replay", &finding_dir) {
        return report_error(&output, &finding_dir, &refusal);
    }
    // The finding already records where its harness was built; resolve it so the
    // user does not have to repeat `--harness`. An explicit `--harness` always wins.
    let harness = match resolve_harness(&finding_dir, args.harness, PASS_HARNESS_HINT) {
        Ok(harness) => harness,
        Err(error) => return report_error(&output, &finding_dir, &error),
    };
    if crate::binary_fuzz::is_binary_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let sandbox = crate::binary_fuzz::SandboxChoice {
            mode: args.sandbox,
            tool: args.sandbox_tool,
        };
        let lane = crate::binary_fuzz::replay_binary_outcome(&finding_dir, &harness, sandbox);
        return finish_lane(&finding_dir, lane, output);
    }
    let sandbox = args.sandbox.unwrap_or(SandboxModeArg::Auto);
    // #345: a divergence `bhf fuzz --differential-harness` found in its loop
    // replays through both builds, each run as this replay runs a harness.
    if crate::differential::in_loop::is_in_loop_finding(&finding_dir) {
        if debugger.is_some() {
            return lane_debugger_error(&output);
        }
        let lane = crate::fuzz::replay_in_loop_divergence(&finding_dir, &harness, |build| {
            harness_runner_for(
                build,
                args.qemu_user.clone(),
                args.qemu_args.clone(),
                sandbox,
                args.sandbox_tool.clone(),
                args.sandbox_strict,
            )
        });
        return finish_lane(&finding_dir, lane, output);
    }
    // One protocol detector for fuzz, replay and minimize: the harness's
    // sources are looked up in every harness dir of the work dir that holds
    // the finding, and a binary staged alone is recognised by what is compiled
    // into it.
    let work = corpus::layout::work_dir_for_finding(&finding_dir);
    let work_dirs: Vec<&Path> = work.iter().map(PathBuf::as_path).collect();
    let detection = crate::protocol_detect::detect(&harness, &work_dirs);
    // A harness from a bhf with a different input format still replays its own
    // findings, but the operator needs to know a regenerated one will not.
    if let Some(note) = harness_format_note_for(&harness, &detection) {
        bhfeprintln!("note: {note}");
    }
    let engine = if is_afl_harness(&harness) {
        HarnessEngine::CAfl
    } else {
        engine_for(detection.protocol)
    };
    // Build the runner ONCE, before dispatching by engine, so every replay path
    // — Ada framed, C libFuzzer, C AFL — honors --qemu-user / sandbox. The C
    // paths used to `return` here with a bare Command::new(harness), silently
    // bypassing the requested runner (#81). Without --qemu-user, the emulator
    // recorded beside a cross-built harness runs it.
    let explicit_qemu = args.qemu_user.is_some();
    let runner = match harness_runner_for(
        harness,
        args.qemu_user,
        args.qemu_args,
        sandbox,
        args.sandbox_tool,
        args.sandbox_strict,
    ) {
        Ok(runner) => runner,
        Err(error) => return report_error(&output, &finding_dir, &error),
    };
    if debugger.is_some() && !explicit_qemu && runner.qemu_prefix().is_some() {
        return report_error(
            &output,
            &finding_dir,
            "--debugger runs the harness natively, and this harness runs under the emulator \
             recorded beside it; start the emulator with its gdb stub (qemu-user -g <port>) and \
             attach gdb to it instead",
        );
    }
    match engine {
        HarnessEngine::CAfl => replay_c(
            &finding_dir,
            &runner,
            CInput::Stdin,
            &detection,
            output,
            debugger.as_ref(),
        ),
        HarnessEngine::CLibFuzzer => replay_c(
            &finding_dir,
            &runner,
            CInput::ArgvFile,
            &detection,
            output,
            debugger.as_ref(),
        ),
        HarnessEngine::AdaStdin if debugger.is_some() => report_error(
            &output,
            &finding_dir,
            "--debugger applies to C/C++ harnesses; this is an Ada harness (debug its \
             `main` under gdb directly)",
        ),
        HarnessEngine::AdaStdin => replay_ada(&finding_dir, &runner, &detection, output),
    }
}

/// The debugger `--debugger <choice>` names, found on PATH, or why the replay
/// cannot use one: the session starts the harness natively, so not under
/// `qemu_user` and not in a `sandboxed` replay (an explicit sandbox tool or
/// `--sandbox-strict`).
fn resolve_debugger(
    choice: &str,
    qemu_user: bool,
    sandboxed: bool,
) -> Result<crate::replay_debugger::Debugger, String> {
    let debugger = crate::replay_debugger::DebuggerChoice::parse(choice).and_then(|choice| {
        crate::replay_debugger::resolve(choice, std::env::var_os("PATH").as_deref())
    })?;
    if qemu_user {
        return Err(
            "--debugger runs the harness natively and cannot be combined with --qemu-user; \
             start qemu-user with -g <port> and attach gdb to it instead"
                .to_owned(),
        );
    }
    if sandboxed {
        return Err(
            "--debugger runs the harness outside the sandbox and cannot be combined with \
             --sandbox firejail|bubblewrap or --sandbox-strict; replay without --debugger to \
             run the testcase sandboxed"
                .to_owned(),
        );
    }
    Ok(debugger)
}

fn is_afl_harness(harness: &Path) -> bool {
    matches!(
        harness.file_name().and_then(|n| n.to_str()),
        Some("main_afl" | "main_afl.exe")
    )
}

/// Print an error the way the chosen output asks for, and return exit code 1.
fn report_error(output: &OutputMode, finding_dir: &Path, error: &str) -> i32 {
    if output.json {
        println!(
            "{}",
            json!({
                "schema_version": REPLAY_SCHEMA,
                "verdict": "error",
                "finding": finding_ref(finding_dir),
                "error": error,
            })
        );
    }
    bhfeprintln!("error: {error}");
    1
}

/// `error` and every error it wraps, joined with `: `.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.ends_with(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

/// Resolve the harness binary for a finding. An explicit `--harness` always
/// wins. Otherwise read the finding's `finding.json` and resolve its recorded
/// `fixture_path` in the work dir holding the finding first (the path bhf ran
/// it at) or, failing that, from `harness_id` against the standard
/// `<work>/auto/<harness_id>/main` layout — trying a couple of work-root
/// candidates relative to the finding directory — and only then a
/// `fixture_path` that points into another work dir. Errors naming every path
/// tried, and ending with `hint` (what the caller's command can do about it),
/// when nothing resolves.
fn resolve_harness(
    finding_dir: &Path,
    explicit: Option<PathBuf>,
    hint: &str,
) -> Result<PathBuf, String> {
    if let Some(harness) = explicit {
        return Ok(explicit_harness(harness));
    }
    let finding_path = finding_dir.join("finding.json");
    let raw: Value = std::fs::read(&finding_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| {
            format!(
                "cannot read {} to auto-resolve the harness. {hint}",
                finding_path.display()
            )
        })?;

    let mut tried: Vec<PathBuf> = Vec::new();
    // The harness dirs searched for a harness binary
    // (`crate::auto::layout::harness_exe_leaves`), each listed once.
    let mut searched: Vec<PathBuf> = Vec::new();

    // 1) `fixture_path` records the harness binary that ran when the finding
    // was observed — the most direct resolution.
    let fixture = raw.get("fixture_path").and_then(|v| v.as_str());
    if let Some(fixture) = fixture {
        for candidate in corpus::finding::fixture_path_candidates(finding_dir, fixture) {
            if candidate.is_file() {
                return Ok(candidate);
            }
            tried.push(candidate);
        }
    }

    // 2) `harness_id` against `<work>/<root>/<harness_id>/<leaf>` for a couple
    // of plausible work roots relative to the finding dir (results layout is
    // `<work>/results/findings/<F-...>/`, recovered via
    // `corpus::layout::work_dir_for_finding`; the finding dir's grandparent and
    // parent are tried too for the legacy and flat layouts).
    if let Some(harness_id) = raw.get("harness_id").and_then(|v| v.as_str()) {
        for work in harness_work_roots(finding_dir) {
            let mut dirs = crate::auto::layout::harness_dir_candidates(&work, harness_id);
            dirs.push(work.join("build").join(harness_id));
            for harness_dir in dirs {
                for leaf in crate::auto::layout::harness_exe_leaves() {
                    let candidate = harness_dir.join(leaf);
                    if candidate.is_file() {
                        return Ok(candidate);
                    }
                }
                if !searched.contains(&harness_dir) {
                    searched.push(harness_dir);
                }
            }
        }
    }

    // 3) A `fixture_path` recorded in another work dir (the original of a
    // copy), as recorded, only once this work dir has no harness for it.
    if let Some(candidate) =
        fixture.and_then(|fixture| corpus::finding::fixture_path_fallback(finding_dir, fixture))
    {
        if candidate.is_file() {
            return Ok(candidate);
        }
        tried.push(candidate);
    }

    let list = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut looked = Vec::new();
    if !tried.is_empty() {
        looked.push(format!("looked at {}", list(&tried)));
    }
    if !searched.is_empty() {
        looked.push(format!(
            "looked in {} for main, main_afl, main.exe or main_afl.exe",
            list(&searched)
        ));
    }
    let looked = if looked.is_empty() {
        "no fixture_path or harness_id recorded in the finding".to_owned()
    } else {
        looked.join("; ")
    };
    Err(format!(
        "could not auto-resolve the harness binary for finding {}; {looked}. {hint}",
        finding_dir.display()
    ))
}

/// An explicit `--harness`: a path, so a relative one is resolved against the
/// current directory, never looked up on `PATH` as a bare program name would
/// be. Absolute, so sandbox binds and the summary's harness line name the
/// file without ambiguity.
pub(crate) fn explicit_harness(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    std::path::absolute(&path).unwrap_or_else(|_| Path::new(".").join(&path))
}

/// The harness a finding records ([`resolve_harness`] without an explicit
/// path): its `fixture_path` resolved in the work dir holding the finding
/// (see [`corpus::finding::fixture_path_candidates`]), then its `harness_id`
/// under `harnesses/`, `auto/`, `generated_harnesses/` and `build/`.
pub(crate) fn recorded_harness(finding_dir: &Path) -> Result<PathBuf, String> {
    recorded_harness_or(finding_dir, PASS_HARNESS_HINT)
}

/// The advice that ends the "no harness" error of a command with `--harness`.
const PASS_HARNESS_HINT: &str = "Pass --harness <path>.";

/// [`recorded_harness`], whose error ends with `hint`: for a command that has
/// no `--harness` to pass.
pub(crate) fn recorded_harness_or(finding_dir: &Path, hint: &str) -> Result<PathBuf, String> {
    resolve_harness(finding_dir, None, hint)
}

/// The input-format note for a generated harness binary (see
/// [`crate::generate_harness::stale_harness_format_note`]), read from the
/// metadata next to it.
fn harness_format_note(harness: &Path) -> Option<String> {
    crate::generate_harness::stale_harness_format_note(harness.parent()?)
}

/// [`harness_format_note`] for the harness replay runs: the metadata next to
/// the binary, else next to the driver source `detection` found, so a binary
/// `bhf build` staged alone into `build/<id>/` is checked against the harness
/// dir it was built from.
fn harness_format_note_for(harness: &Path, detection: &Detection) -> Option<String> {
    if harness.parent()?.join("generation-metadata.json").is_file() {
        return harness_format_note(harness);
    }
    match &detection.basis {
        ProtocolBasis::SourceMarker(source) | ProtocolBasis::PlainSource(source) => {
            crate::generate_harness::stale_harness_format_note(source.parent()?)
        }
        _ => None,
    }
}

/// The note for a finding whose testcase was recorded against another harness
/// input format than the harness replay runs (see
/// [`crate::generate_harness::finding_format_note`]): the metadata next to the
/// binary, else next to the driver source `detection` found.
fn finding_format_note_for(raw: &Value, harness: &Path, detection: &Detection) -> Option<String> {
    let dir = harness.parent()?;
    if dir.join("generation-metadata.json").is_file() {
        return crate::generate_harness::finding_format_note(raw, dir);
    }
    match &detection.basis {
        ProtocolBasis::SourceMarker(source) | ProtocolBasis::PlainSource(source) => {
            crate::generate_harness::finding_format_note(raw, source.parent()?)
        }
        _ => None,
    }
}

/// Candidate fuzz-work roots for a finding directory, most-likely first. The
/// results layout nests findings as `<work>/results/findings/<F-...>/` (and
/// the legacy one `<work>/findings/<F-...>/`), so the work root comes from
/// [`corpus::layout::work_dir_for_finding`]; only a finding outside such a
/// layout falls back to its grandparent and parent.
fn harness_work_roots(finding_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |p: PathBuf| {
        if !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Some(work) = corpus::layout::work_dir_for_finding(finding_dir) {
        // `results/` and `results/findings/` are not work dirs.
        push(work);
        return roots;
    }
    if let Some(grandparent) = finding_dir.parent().and_then(Path::parent) {
        push(grandparent.to_path_buf());
    }
    if let Some(parent) = finding_dir.parent() {
        push(parent.to_path_buf());
    }
    roots
}

/// How a C/C++ harness takes the testcase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CInput {
    /// libFuzzer single-input mode and bhf's driver: `./harness <file>`.
    ArgvFile,
    /// AFL persistent mode: the bytes on stdin.
    Stdin,
}

/// One execution of a C/C++ harness on a testcase.
#[derive(Debug)]
pub(crate) struct CRun {
    pub(crate) status: Option<std::process::ExitStatus>,
    pub(crate) timed_out: bool,
    pub(crate) duration: Duration,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    /// The variables the harness was given on top of the inherited
    /// environment.
    pub(crate) env: Vec<(String, String)>,
    /// The RSS limit in MB the harness ran past, when it was killed for it.
    pub(crate) rss_exceeded: Option<usize>,
}

impl CRun {
    /// The crash this run reported: a sanitizer report, or an undiagnosed
    /// fatal signal shaped the way the fuzz loop records one.
    pub(crate) fn report(&self) -> Option<corpus::SanitizerReport> {
        if self.rss_exceeded.is_some() {
            return Some(crate::fuzz::rss_limit_report());
        }
        let stderr = String::from_utf8_lossy(&self.stderr);
        match self.status.filter(|_| !self.timed_out) {
            Some(status) => crate::fuzz::crash_of(&status, &stderr),
            None => corpus::parse_sanitizer_report(&stderr),
        }
    }

    /// The crash this run reported, as bhf records a crash of the finding
    /// `raw`'s harness: [`Self::report`], with the attribution `bhf auto`
    /// gives a COBOL harness's crash
    /// ([`crate::auto::cobol_oracle::attribute_report`]), so it compares with
    /// the finding as it was recorded.
    pub(crate) fn report_for(&self, raw: &Value) -> Option<corpus::SanitizerReport> {
        let mut report = self.report()?;
        crate::auto::cobol_oracle::attribute_report(
            raw,
            &mut report,
            &String::from_utf8_lossy(&self.stderr),
        );
        Some(report)
    }

    fn exit(&self) -> ExitSummary {
        let (code, signal) = exit_parts(self.status);
        ExitSummary::process(
            code,
            signal,
            self.timed_out.then_some(REPLAY_TIMEOUT),
            self.duration,
        )
    }
}

/// How the harness ended, from the exit of the command it ran in. The sandbox
/// launchers do as a shell does: for a harness that signal N killed, they exit
/// with status 128 + N.
#[cfg(unix)]
pub(crate) fn harness_status(
    runner: &HarnessRunner,
    status: std::process::ExitStatus,
) -> std::process::ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    let signal = status.code().map_or(0, |code| code - 128);
    if (1..=64).contains(&signal) && runner.sandbox_metadata().mode != "none" {
        std::process::ExitStatus::from_raw(signal)
    } else {
        status
    }
}

#[cfg(not(unix))]
pub(crate) fn harness_status(
    _runner: &HarnessRunner,
    status: std::process::ExitStatus,
) -> std::process::ExitStatus {
    status
}

#[cfg(unix)]
fn exit_parts(status: Option<std::process::ExitStatus>) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    status.map_or((None, None), |status| (status.code(), status.signal()))
}

#[cfg(not(unix))]
fn exit_parts(status: Option<std::process::ExitStatus>) -> (Option<i32>, Option<i32>) {
    (status.and_then(|status| status.code()), None)
}

fn signal_name(signal: i32) -> Option<&'static str> {
    Some(match signal {
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        11 => "SIGSEGV",
        _ => return None,
    })
}

/// Whether the finding records a leak, which only reproduces with leak
/// detection on.
pub(crate) fn is_leak_finding(raw: &Value) -> bool {
    corpus::sanitizer_options::is_leak_record(raw)
}

/// The environment of a C/C++ replay: the fuzz child's sanitizer options and,
/// for an argv-file harness (the builtin engine's lanes), the runtrace shim
/// (native runs only), the recorded runtime mode and any env the finding
/// recorded as injected (which wins). Minimization runs the testcase and every
/// reduction with it too, so it reproduces what `bhf replay` reproduces.
pub(crate) fn replay_env(
    parsed: &Value,
    runner: &HarnessRunner,
    input: CInput,
) -> Vec<(String, String)> {
    let mut env = crate::fuzz::sanitizer_child_env_for(
        is_leak_finding(parsed),
        runner.qemu_prefix().is_some(),
    );
    // As for a fuzz child: ASan's crash symbolizer would consult the host's
    // debuginfod server (`DEBUGINFOD_URLS`, set on stock Ubuntu) and can wait
    // on it past the replay timeout. Local symbolization still names frames.
    env.push(("DEBUGINFOD_URLS".to_owned(), String::new()));
    // A RealtimeSanitizer build comes from a newer clang than the host's
    // default: name a symbolizer it can run, so its report names frames.
    if crate::auto::sanitizer_replay::llvm_symbolizer().is_some() {
        env.push((
            "RTSAN_OPTIONS".to_owned(),
            crate::auto::sanitizer_replay::with_symbolizer(""),
        ));
    }
    if input == CInput::Stdin {
        return env;
    }

    // Slice C: recover the runtime_mode block the auto loop stamped
    // into this finding. Pre-Slice-C findings have no such block —
    // `pass` falls back to "audit" and `env_injected` to an empty
    // map so replay still runs (just without env injection).
    let runtime_mode = parsed.get("runtime_mode").and_then(|v| v.as_object());
    let pass = runtime_mode
        .and_then(|m| m.get("pass"))
        .and_then(|v| v.as_str())
        .unwrap_or("audit");
    let env_injected: Vec<(String, String)> = runtime_mode
        .and_then(|m| m.get("env_injected"))
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default();

    // The host LD_PRELOAD runtrace shim is a HOST .so, so it is injected only
    // for a NATIVE replay — never forced into a foreign process running under
    // qemu-user (#81) — and, as when fuzzing, never into an interpreter or VM
    // launcher: the runtime's own startup trips it, and the CLR hangs under
    // it until the replay times out.
    let launcher = runner
        .harness_path()
        .parent()
        .is_some_and(crate::auto::attempt::harness_owns_runtime_instrumentation);
    if runner.qemu_prefix().is_none() && !launcher {
        if let Some(shim) = crate::auto::shim_path::locate() {
            env.push((
                "LD_PRELOAD".to_owned(),
                crate::auto::shim_path::ld_preload_value(&shim),
            ));
        }
    }
    env.push(("BHF_RUNTRACE_MODE".to_owned(), pass.to_owned()));
    env.extend(env_injected);
    // The shim's mode gates the campaign ran with (#312): a desocketed
    // server replayed without its gate would bind a real port and wait.
    env.extend(corpus::finding::recorded_shim_env(parsed));
    env
}

/// Run `testcase` through a C/C++ harness the way the fuzz child ran it: via
/// the runner (so --qemu-user / sandbox apply, or a strict sandbox is rejected
/// early), with the finding's recorded environment and the fuzz child's
/// sanitizer options. Output is drained while the harness runs, so a long
/// sanitizer report cannot block it.
pub(crate) fn run_c_testcase(
    raw: &Value,
    runner: &HarnessRunner,
    input: CInput,
    testcase_path: &Path,
    timeout: Duration,
) -> Result<CRun, String> {
    run_c_testcase_with_env(raw, runner, input, testcase_path, timeout, &[])
}

/// [`run_c_testcase`] with `extra_env` set on top of the replay environment.
pub(crate) fn run_c_testcase_with_env(
    raw: &Value,
    runner: &HarnessRunner,
    input: CInput,
    testcase_path: &Path,
    timeout: Duration,
    extra_env: &[(String, String)],
) -> Result<CRun, String> {
    let env: Vec<(String, String)> = replay_env(raw, runner, input)
        .into_iter()
        .chain(extra_env.iter().cloned())
        .collect();
    run_c_harness(
        runner,
        input,
        testcase_path,
        timeout,
        &env,
        recorded_rss_limit_mb(raw),
    )
}

/// The `--rss-limit-mb` a replay of finding `raw` runs under: the one it
/// recorded, else, for an out-of-memory finding recorded without it, `bhf
/// auto`'s default, so its testcase cannot allocate the host's memory.
pub(crate) fn recorded_rss_limit_mb(raw: &Value) -> Option<usize> {
    raw.get("rss_limit_mb")
        .and_then(Value::as_u64)
        .and_then(|mb| usize::try_from(mb).ok())
        .filter(|mb| *mb > 0)
        .or_else(|| {
            (raw.get("rule_id").and_then(Value::as_str) == Some("BHF-209"))
                .then(crate::auto::cli::default_auto_rss_limit_mb)
        })
}

/// Run `testcase_path` through a C/C++ harness via `runner` with exactly the
/// variables `env` sets on top of the inherited environment. The harness runs
/// in its own process group: a timeout kills it and everything it started
/// (a launcher's children too), and its output pipes are drained for a
/// bounded time after it ends, so a descendant that keeps a pipe open cannot
/// hang the replay.
///
/// With `rss_limit_mb`, the group is also killed as soon as the harness's
/// resident set passes it, as the fuzz loop's `--rss-limit-mb` watchdog does,
/// and the run reports that out-of-memory crash.
///
/// A run that ended before its harness started ([`never_started`]) never ran
/// the testcase, and is made again.
pub(crate) fn run_c_harness(
    runner: &HarnessRunner,
    input: CInput,
    testcase_path: &Path,
    timeout: Duration,
    env: &[(String, String)],
    rss_limit_mb: Option<usize>,
) -> Result<CRun, String> {
    let mut attempt = 1;
    loop {
        let run = run_c_harness_once(runner, input, testcase_path, timeout, env, rss_limit_mb)?;
        if attempt == crate::auto::msan::MSAN_START_ATTEMPTS
            || !never_started(runner, run.status, &run.stderr)
        {
            return Ok(run);
        }
        attempt += 1;
    }
}

/// Whether a run of `runner`'s harness ended before the harness started, by its
/// `status` and what it wrote: MSan's runtime found its memory taken
/// ([`crate::auto::msan::msan_could_not_start`]), or an old ASan's did, which ends
/// in a fault without a word, or firejail gave up. The next try may do better.
pub(crate) fn never_started(
    runner: &HarnessRunner,
    status: Option<std::process::ExitStatus>,
    stderr: &[u8],
) -> bool {
    /// SIGSEGV, as the number of the signal and as a shell's exit status.
    const FAULT: [(Option<i32>, Option<i32>); 2] = [(None, Some(11)), (Some(139), None)];
    crate::auto::msan::msan_could_not_start(stderr)
        || replay_min::firejail_gave_up(stderr)
        || stderr.is_empty()
            && FAULT.contains(&exit_parts(status))
            && runner.may_fault_before_main()
}

/// One run of [`run_c_harness`].
fn run_c_harness_once(
    runner: &HarnessRunner,
    input: CInput,
    testcase_path: &Path,
    timeout: Duration,
    env: &[(String, String)],
    rss_limit_mb: Option<usize>,
) -> Result<CRun, String> {
    use std::process::Stdio;

    let harness = runner.harness_path();
    let bytes = match input {
        CInput::Stdin => Some(
            std::fs::read(testcase_path)
                .map_err(|error| format!("read {}: {error}", testcase_path.display()))?,
        ),
        CInput::ArgvFile => None,
    };
    // `env` is not set on `std::env`: the parent env is untouched between
    // replays in one process.
    let mut cmd = runner
        .clone()
        .with_env(env.iter().cloned())
        .command_wrapped(testcase_path)
        .map_err(|error| format!("replay runner: {}", error_chain(&error)))?;
    if input == CInput::ArgvFile {
        cmd.arg(testcase_path);
    }
    cmd.stdin(if input == CInput::Stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    replay_min::process::isolate_process_group(&mut cmd);
    let started = Instant::now();
    let mut child =
        spawn_harness(&mut cmd).map_err(|error| format!("spawn {}: {error}", harness.display()))?;
    // An interrupted bhf kills what the harness started, too.
    let mut group = replay_min::process::guard_process_group(&child);
    let stdout = child
        .stdout
        .take()
        .map(|pipe| Capture::start(pipe, Keep::Head(MAX_CAPTURED_OUTPUT)));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| Capture::start(pipe, Keep::Head(MAX_CAPTURED_OUTPUT)));
    // Written on a thread, so a harness that never reads an input larger than
    // the pipe buffer cannot block the timeout below.
    let writer = bytes.and_then(|bytes| replay_min::process::feed_stdin(&mut child, bytes));
    // Whatever the harness left running would keep the pipes open: the wait
    // kills its whole group, before the harness is reaped.
    let (status, ended) = group
        .wait_then_kill_unless(&mut child, timeout, |pid| {
            rss_limit_mb.is_some_and(|limit| {
                crate::fuzz::process_rss_mb(pid).is_some_and(|rss| rss > limit)
            })
        })
        .map_err(|error| format!("poll {}: {error}", harness.display()))?;
    let timed_out = ended == replay_min::process::Ended::TimedOut;
    let rss_exceeded = rss_limit_mb.filter(|_| ended == replay_min::process::Ended::Stopped);
    let duration = started.elapsed();
    // A harness that exits before reading all of its input closes the pipe;
    // its exit status, not the write, is the result.
    if let Some(writer) = writer {
        let _ = replay_min::process::join_bounded(writer, replay_min::process::DRAIN_GRACE);
    }
    let written = |capture: Option<Capture>| {
        capture
            .map(|capture| capture.finish(started + duration).bytes)
            .unwrap_or_default()
    };
    Ok(CRun {
        status: status.map(|status| harness_status(runner, status)),
        timed_out,
        duration,
        stdout: written(stdout),
        stderr: written(stderr),
        env: env.to_vec(),
        rss_exceeded,
    })
}

pub(crate) const REPLAY_SCHEMA: &str = "bhf.replay.v1";

/// The decoded harness arguments `--show-args` reports.
#[derive(Debug, Serialize)]
struct ArgumentsReport {
    /// The traced values, in the order the harness printed them.
    traced: Vec<corpus::decoded_args::TracedArg>,
    /// The parameter whose buffer the replayed memory access hit.
    #[serde(skip_serializing_if = "Option::is_none")]
    accessed_parameter: Option<Value>,
    /// Why nothing was traced.
    #[serde(skip_serializing_if = "Option::is_none")]
    unavailable: Option<String>,
}

impl ArgumentsReport {
    fn unavailable(reason: impl Into<String>) -> Self {
        ArgumentsReport {
            traced: Vec::new(),
            accessed_parameter: None,
            unavailable: Some(reason.into()),
        }
    }

    /// The arguments a replayed harness printed on `stderr`, and the parameter
    /// whose buffer `report`'s memory access hit. `passthrough` is a harness
    /// that hands the input to the project's own `LLVMFuzzerTestOneInput`.
    fn from_run(
        harness: &Path,
        passthrough: bool,
        stderr: &[u8],
        report: Option<&corpus::SanitizerReport>,
        input: Option<&[u8]>,
    ) -> Self {
        let mut traced = corpus::decoded_args::parse_arg_trace(&String::from_utf8_lossy(stderr));
        if let Some(input) = input {
            corpus::decoded_args::annotate_length_prefixes(&mut traced, input);
        }
        if traced.is_empty() {
            return Self::unavailable(if passthrough {
                PASSTHROUGH_NO_ARGUMENTS
            } else if crate::fuzz::harness_has_arg_trace(harness) {
                "the harness printed no BHF_ARG lines: it decodes no arguments, or stopped before \
                 decoding them"
            } else {
                "the harness was built without the argument trace; regenerate it with this bhf, \
                 or read the arguments under a debugger (see the C/C++ guide)"
            });
        }
        let accessed_parameter = report
            .and_then(|report| report.access.as_ref())
            .and_then(|access| serde_json::to_value(access).ok())
            .and_then(|access| corpus::decoded_args::accessed_parameter(&access, &traced));
        ArgumentsReport {
            traced,
            accessed_parameter,
            unavailable: None,
        }
    }

    fn lines(&self) -> Vec<String> {
        if let Some(reason) = &self.unavailable {
            return vec![format!("--- no decoded arguments: {reason} ---")];
        }
        let mut lines = vec!["--- decoded arguments (BHF_TRACE_ARGS=1) ---".to_owned()];
        lines.extend(
            corpus::decoded_args::render_table(&self.traced)
                .into_iter()
                .map(|line| format!("  {line}")),
        );
        if let Some(parameter) = &self.accessed_parameter {
            lines.push(accessed_parameter_line(parameter));
        }
        lines
    }
}

/// Why a passthrough harness has no decoded arguments.
pub(crate) const PASSTHROUGH_NO_ARGUMENTS: &str =
    "this harness passes the input straight to LLVMFuzzerTestOneInput; it decodes no parameters";

/// The marker bhf's driver for a passthrough libFuzzer entry point carries in
/// its `main.c`/`main.cpp`.
const PASSTHROUGH_MARKER: &str = "driver for a passthrough libFuzzer entrypoint";

/// Whether the harness in one of `dirs` (its own dir, the driver source dir,
/// the harness dirs of its work dir) passes the input straight to the
/// project's `LLVMFuzzerTestOneInput`: its generation metadata names that as
/// the target, or its driver source carries the passthrough marker.
pub(crate) fn is_passthrough_harness(dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|dir| {
        crate::generate_harness::recorded_target_function(dir).as_deref()
            == Some("LLVMFuzzerTestOneInput")
            || ["main.c", "main.cpp"].iter().any(|name| {
                std::fs::read_to_string(dir.join(name))
                    .is_ok_and(|source| source.contains(PASSTHROUGH_MARKER))
            })
    })
}

/// What the glue a lane writes around a project routine says about the
/// `LLVMFuzzerTestOneInput` it defines (the Fortran and COBOL lanes build that
/// glue on the passthrough driver path, with no generation metadata): bhf
/// generated this entry, so its frames are harness code, not the target's.
pub(crate) const GENERATED_ENTRY_MARKER: &str = "bhf generated this fuzz entry";

/// The glue files a lane writes beside its driver that define the fuzz entry.
const GENERATED_ENTRY_GLUE: &[&str] = &["fortran_glue.c", "cobol_glue.c"];

/// Whether the harness in one of `dirs` drives the project through a fuzz
/// entry bhf generated: a lane's glue carrying [`GENERATED_ENTRY_MARKER`].
pub(crate) fn has_generated_entry(dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|dir| {
        GENERATED_ENTRY_GLUE.iter().any(|name| {
            std::fs::read_to_string(dir.join(name))
                .is_ok_and(|source| source.contains(GENERATED_ENTRY_MARKER))
        })
    })
}

/// The dirs a harness's sources and metadata may be in: beside the binary,
/// beside the driver source `detection` found, and the harness dirs of the
/// finding's work dir.
pub(crate) fn harness_source_dirs(
    finding_dir: Option<&Path>,
    raw: &Value,
    harness: &Path,
    detection: Option<&Detection>,
) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = harness
        .parent()
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    if let Some(ProtocolBasis::SourceMarker(source) | ProtocolBasis::PlainSource(source)) =
        detection.map(|detection| &detection.basis)
    {
        dirs.extend(source.parent().map(Path::to_path_buf));
    }
    if let (Some(work), Some(id)) = (
        finding_dir.and_then(corpus::layout::work_dir_for_finding),
        raw.get("harness_id").and_then(Value::as_str),
    ) {
        dirs.extend(crate::auto::layout::harness_dir_candidates(&work, id));
    }
    dirs.dedup();
    dirs
}

/// `the access hit parameter `buffer`'s buffer at offset 1`.
pub(crate) fn accessed_parameter_line(parameter: &Value) -> String {
    let name = parameter.get("name").and_then(Value::as_str).unwrap_or("?");
    let offset = parameter
        .get("offset")
        .map(Value::to_string)
        .unwrap_or_default();
    match parameter.get("basis").and_then(Value::as_str) {
        Some("region_start") => {
            format!("  the access hit parameter `{name}`'s buffer, at offset {offset}")
        }
        Some("region_interior") => format!(
            "  the access hit parameter `{name}`'s buffer, which starts inside the region, at \
             offset {offset}"
        ),
        _ => format!(
            "  the faulting address is {offset} byte(s) past parameter `{name}` (the nearest \
             traced pointer below it)"
        ),
    }
}

#[derive(Debug, Serialize)]
struct FindingRef {
    id: String,
    dir: String,
}

fn finding_ref(finding_dir: &Path) -> FindingRef {
    FindingRef {
        id: finding_dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        dir: finding_dir.display().to_string(),
    }
}

/// How a replayed process ended.
#[derive(Debug, Serialize)]
pub(crate) struct ExitSummary {
    code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    duration_ms: u64,
    text: String,
}

impl ExitSummary {
    /// A process that exited with `code`, was killed by `signal`, or was
    /// killed after running past `timed_out_after`.
    pub(crate) fn process(
        code: Option<i32>,
        signal: Option<i32>,
        timed_out_after: Option<Duration>,
        duration: Duration,
    ) -> Self {
        let seconds = duration.as_secs_f64();
        let text = match (timed_out_after, code, signal) {
            (Some(limit), _, _) => format!("timed out after {} (killed)", seconds_text(limit)),
            (None, _, Some(signal)) => match signal_name(signal) {
                Some(name) => format!("signal {signal} ({name}) after {seconds:.2}s"),
                None => format!("signal {signal} after {seconds:.2}s"),
            },
            (None, Some(code), None) => format!("exit status {code} after {seconds:.2}s"),
            (None, None, None) => format!("exit status unknown after {seconds:.2}s"),
        };
        Self::described(code, signal, timed_out_after.is_some(), duration, text)
    }

    /// An ending the lane describes itself (`text`).
    pub(crate) fn described(
        code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
        duration: Duration,
        text: String,
    ) -> Self {
        Self {
            code,
            signal,
            timed_out,
            duration_ms: u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
            text,
        }
    }
}

/// `10s`, or `1.5s` for a limit that is not a whole number of seconds.
fn seconds_text(duration: Duration) -> String {
    if duration.subsec_millis() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{:.1}s", duration.as_secs_f64())
    }
}

#[derive(Debug, Serialize)]
struct HarnessSummary {
    path: String,
    protocol: String,
    protocol_basis: String,
    sha256: Option<String>,
    recorded_sha256: Option<String>,
    sha256_matches: Option<bool>,
}

#[derive(Debug, Serialize)]
struct TestcaseSummary {
    path: String,
    size: Option<u64>,
    sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct CrashSummary {
    rule: String,
    kind: String,
    sanitizer: Option<String>,
    message: String,
    sink: Option<String>,
    location: Option<String>,
    frames: Vec<String>,
    access: Option<Value>,
    access_text: Option<String>,
    allocated: Vec<String>,
}

/// What an event-log replay compared, in words: the exception the finding
/// records and every exception the replayed testcase raised.
#[derive(Debug, Serialize)]
struct ExceptionReport {
    recorded: Option<replay_min::RaisedException>,
    replayed: Vec<replay_min::RaisedException>,
}

#[derive(Debug, Serialize)]
struct OutputCapture {
    stdout: String,
    stderr: String,
}

/// One labelled line of a replay summary.
#[derive(Debug, Serialize)]
pub(crate) struct Detail {
    pub(crate) label: String,
    pub(crate) value: String,
}

impl Detail {
    pub(crate) fn new(label: &str, value: impl Into<String>) -> Self {
        Self {
            label: label.to_owned(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ReplaySummary {
    schema_version: &'static str,
    verdict: &'static str,
    finding: FindingRef,
    /// The replay lane of a finding that is not replayed through a C/C++ or
    /// Ada harness: `binary`, `rehost`, `session`, `collector` or `transport`.
    #[serde(skip_serializing_if = "Option::is_none")]
    lane: Option<&'static str>,
    recorded_rule: Option<String>,
    recorded_sink: Option<String>,
    compared: Vec<crash_identity::Check>,
    differences: Vec<String>,
    /// What qualifies the verdict (an unsymbolized replay, for one).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
    crash: Option<CrashSummary>,
    /// The Ada lane compares event-log signatures instead of reports.
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<Value>,
    /// The Ada lane: what the finding recorded it raised and what the replay
    /// raised, each with its message, raise site and handler.
    #[serde(skip_serializing_if = "Option::is_none")]
    exceptions: Option<ExceptionReport>,
    /// What a non-harness lane reports beyond its verdict.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<Detail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit: Option<ExitSummary>,
    /// The harness or target binary that ran; absent for a lane that runs none.
    #[serde(skip_serializing_if = "Option::is_none")]
    harness: Option<HarnessSummary>,
    testcase: TestcaseSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<OutputCapture>,
    /// `--show-args`: the decoded harness arguments, or why there are none.
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<ArgumentsReport>,
    /// `--debugger`: the batch debugger session.
    #[serde(skip_serializing_if = "Option::is_none")]
    debugger: Option<crate::replay_debugger::DebuggerSession>,
    /// The replay log this replay wrote, when it could be written:
    /// `<finding>/replay.log`, or `<finding>/replay-other-harness.log` for a
    /// replay of another harness that does not match ([`replay_log_name`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_log: Option<String>,
    /// `bhf replay` printed the status line first; kept for the text view.
    #[serde(skip)]
    status_line: String,
    #[serde(skip)]
    compared_line: String,
}

pub(crate) fn sha256_file(path: &Path) -> Option<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
    }
    Some(corpus::hex_lower(&hasher.finalize()))
}

fn harness_summary(raw: &Value, harness: &Path, detection: &Detection) -> HarnessSummary {
    binary_summary(
        raw,
        harness,
        detection.protocol.label().to_owned(),
        detection.basis.describe(),
    )
}

/// The build sha256 the finding `raw` records (`build.binary.sha256`, or a
/// binary finding's `binary.sha256`).
fn recorded_build_sha256(raw: &Value) -> Option<&str> {
    ["/build/binary/sha256", "/binary/sha256"]
        .iter()
        .find_map(|pointer| raw.pointer(pointer).and_then(Value::as_str))
}

/// Whether `binary` is the build the finding `raw` was recorded with: its
/// sha256 against the recorded one; `None` when either is unknown.
pub(crate) fn recorded_build_matches(raw: &Value, binary: &Path) -> Option<bool> {
    sha256_matches(sha256_file(binary).as_deref(), recorded_build_sha256(raw))
}

fn sha256_matches(sha256: Option<&str>, recorded: Option<&str>) -> Option<bool> {
    sha256.zip(recorded).map(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The binary that ran, its sha256, and whether that is the sha256 the finding
/// recorded (`build.binary.sha256`, or a binary finding's `binary.sha256`).
fn binary_summary(raw: &Value, path: &Path, protocol: String, basis: String) -> HarnessSummary {
    let sha256 = sha256_file(path);
    let recorded_sha256 = recorded_build_sha256(raw).map(str::to_owned);
    let sha256_matches = sha256_matches(sha256.as_deref(), recorded_sha256.as_deref());
    HarnessSummary {
        path: path.display().to_string(),
        protocol,
        protocol_basis: basis,
        sha256,
        recorded_sha256,
        sha256_matches,
    }
}

fn testcase_summary(path: &Path) -> TestcaseSummary {
    TestcaseSummary {
        path: path.display().to_string(),
        size: std::fs::metadata(path).ok().map(|m| m.len()),
        sha256: sha256_file(path),
    }
}

fn frame_line(index: usize, frame: &corpus::sanitizer::StackFrame) -> String {
    let location = match (&frame.file, frame.line) {
        (Some(file), Some(line)) => format!(" {file}:{line}"),
        (Some(file), None) => format!(" {file}"),
        _ => String::new(),
    };
    format!("#{index} {}{location}", frame.function)
}

fn access_text(access: &corpus::sanitizer::MemoryAccess) -> String {
    let direction = match access.direction {
        corpus::sanitizer::AccessDirection::Read => "READ",
        corpus::sanitizer::AccessDirection::Write => "WRITE",
        corpus::sanitizer::AccessDirection::Unknown => "access",
    };
    let mut text = direction.to_owned();
    if let Some(size) = access.size {
        text.push_str(&format!(" of size {size}"));
    }
    if let Some(address) = &access.address {
        text.push_str(&format!(" at {address}"));
    }
    if let Some(hint) = &access.address_hint {
        text.push_str(&format!(" ({hint})"));
    }
    if let Some(region) = &access.region {
        let mut parts = Vec::new();
        if let (Some(relation), Some(distance)) = (&region.relation, region.distance) {
            parts.push(format!("{distance} bytes {relation}"));
        }
        let object = match (&region.variable, region.size) {
            (Some(variable), Some(size)) => format!("{} '{variable}' of {size} bytes", region.kind),
            (Some(variable), None) => format!("{} '{variable}'", region.kind),
            (None, Some(size)) => format!("a {size}-byte {} region", region.kind),
            (None, None) => format!("a {} region", region.kind),
        };
        parts.push(object);
        if let Some(offset) = region.offset {
            parts.push(format!("(offset {offset})"));
        }
        text.push_str(&format!("; {}", parts.join(" ")));
    }
    text
}

fn crash_summary(report: &corpus::SanitizerReport) -> CrashSummary {
    let access = report.access.as_deref();
    CrashSummary {
        rule: report.rule_id.to_owned(),
        kind: report.kind.clone(),
        sanitizer: report.sanitizer.map(|s| s.as_str().to_owned()),
        message: report.message.clone(),
        sink: crash_identity::replayed_sink(report),
        location: report.site(),
        frames: report
            .stack
            .iter()
            .take(SUMMARY_FRAMES)
            .enumerate()
            .map(|(index, frame)| frame_line(index, frame))
            .collect(),
        access: access.and_then(|access| serde_json::to_value(access).ok()),
        access_text: access.map(access_text),
        allocated: access
            .map(|access| {
                access
                    .alloc_stack
                    .iter()
                    .take(3)
                    .enumerate()
                    .map(|(index, frame)| frame_line(index, frame))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// Render the human summary: the status line, then one labelled line each.
fn render_text(summary: &ReplaySummary) -> Vec<String> {
    let mut lines = vec![summary.status_line.clone()];
    let mut push = |label: &str, value: String| {
        lines.push(format!("  {label:<10} {value}"));
    };
    push(
        "finding",
        format!("{} ({})", summary.finding.id, summary.finding.dir),
    );
    if !summary.compared_line.is_empty() {
        push("compared", summary.compared_line.clone());
    }
    for difference in &summary.differences {
        push("differs", difference.clone());
    }
    for note in &summary.notes {
        push("note", note.clone());
    }
    match &summary.crash {
        Some(crash) => {
            let sanitizer = crash
                .sanitizer
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            push(
                "crash",
                format!(
                    "{} {}{sanitizer}: {}",
                    crash.rule, crash.kind, crash.message
                ),
            );
            if let Some(sink) = &crash.sink {
                push("sink", sink.clone());
            }
            if let Some(location) = &crash.location {
                push("reported", location.clone());
            }
            for (index, frame) in crash.frames.iter().enumerate() {
                push(if index == 0 { "frames" } else { "" }, frame.clone());
            }
            if let Some(access) = &crash.access_text {
                push("access", access.clone());
            }
            for (index, frame) in crash.allocated.iter().enumerate() {
                push(if index == 0 { "allocated" } else { "" }, frame.clone());
            }
        }
        None if summary.signature.is_none() && summary.lane.is_none() => {
            push("crash", "none reported".to_owned());
        }
        None => {}
    }
    for detail in &summary.details {
        push(&detail.label, detail.value.clone());
    }
    if let Some(signature) = &summary.signature {
        push("signature", signature_text(signature));
    }
    if let Some(exit) = &summary.exit {
        push("exit", exit.text.clone());
    }
    if let Some(harness) = &summary.harness {
        let build = match (harness.sha256_matches, &harness.recorded_sha256) {
            (Some(true), _) => "; sha256 matches the recorded build".to_owned(),
            (Some(false), Some(recorded)) => format!(
                "; WARNING: sha256 differs from the recorded build ({}), so this is not the \
                 binary the finding was recorded with",
                short_hash(recorded)
            ),
            _ => String::new(),
        };
        push(
            if summary.lane.is_some() {
                "binary"
            } else {
                "harness"
            },
            format!(
                "{} ({}: {}){build}",
                harness.path, harness.protocol, harness.protocol_basis
            ),
        );
    }
    let testcase = &summary.testcase;
    push(
        "testcase",
        format!(
            "{}, {} bytes, sha256 {}",
            testcase.path,
            testcase
                .size
                .map_or_else(|| "?".to_owned(), |size| size.to_string()),
            testcase.sha256.as_deref().map_or("?", short_hash)
        ),
    );
    if let Some(log) = &summary.replay_log {
        push("log", log.clone());
    }
    lines
}

/// The file a replay writes in the finding dir: what ran and its raw output
/// (a replay of another harness that does not match writes
/// [`OTHER_HARNESS_REPLAY_LOG`] instead). Neither is an evidence file of the
/// finding (results/ does not hash them as one); results/ is rebuilt after
/// either is written so the attestation covers it.
pub(crate) const REPLAY_LOG: &str = "replay.log";
/// What a replay of another harness than the finding's own writes instead of
/// [`REPLAY_LOG`] when it does not reproduce the finding, so `replay.log`
/// keeps the replay of the finding's own harness (see [`replay_log_name`]).
pub(crate) const OTHER_HARNESS_REPLAY_LOG: &str = "replay-other-harness.log";
/// Bytes of one output stream a replay log keeps from its start, and from
/// its end (where a sanitizer report is).
const REPLAY_LOG_HEAD: usize = 256 * 1024;
const REPLAY_LOG_TAIL: usize = 768 * 1024;

/// Write the replay log for `summary` in `finding_dir` (`replay.log`, or
/// `replay-other-harness.log`; see [`replay_log_name`]): the verdict and what
/// ran, then the harness's stderr and stdout (`streams`, each bounded to its
/// first and last bytes), then a debugger session's transcript. `None` when
/// there was nothing to write it to (a read-only finding dir).
fn write_replay_log(
    finding_dir: &Path,
    summary: &ReplaySummary,
    streams: Option<(&[u8], &[u8])>,
    no_output: &str,
) -> Option<PathBuf> {
    let mut log = String::new();
    log.push_str(&format!(
        "bhf replay at {}\n",
        corpus::finding::now_rfc3339()
    ));
    log.push_str(&format!("finding: {}\n", summary.finding.id));
    log.push_str(&format!("verdict: {}\n", summary.verdict));
    log.push_str(&format!("status: {}\n", summary.status_line));
    if let Some(lane) = summary.lane {
        log.push_str(&format!("lane: {lane}\n"));
    }
    if let Some(harness) = &summary.harness {
        log.push_str(&format!(
            "harness: {} ({})\n",
            harness.path, harness.protocol
        ));
    }
    log.push_str(&format!("testcase: {}\n", summary.testcase.path));
    if let Some(exit) = &summary.exit {
        log.push_str(&format!("exit: {}\n", exit.text));
    }
    if let Some(crash) = &summary.crash {
        log.push_str(&format!(
            "crash: {} {}: {}\n",
            crash.rule, crash.kind, crash.message
        ));
        if let Some(location) = &crash.location {
            log.push_str(&format!("reported: {location}\n"));
        }
    }
    for difference in &summary.differences {
        log.push_str(&format!("differs: {difference}\n"));
    }
    for detail in &summary.details {
        if detail.label.is_empty() {
            log.push_str(&format!("  {}\n", detail.value));
        } else {
            log.push_str(&format!("{}: {}\n", detail.label, detail.value));
        }
    }
    match streams {
        Some((stdout, stderr)) => {
            for (name, bytes) in [("stderr", stderr), ("stdout", stdout)] {
                log.push_str(&format!("--- harness {name} ({} bytes) ---\n", bytes.len()));
                log.push_str(&bounded_stream(bytes));
                if !log.ends_with('\n') {
                    log.push('\n');
                }
            }
        }
        None => log.push_str(&format!("--- no harness output: {no_output} ---\n")),
    }
    if let Some(session) = &summary.debugger {
        log.push_str("--- debugger session ---\n");
        for line in session.lines() {
            log.push_str(&line);
            log.push('\n');
        }
    }
    let path = finding_dir.join(replay_log_name(finding_dir, summary));
    std::fs::write(&path, log).ok()?;
    Some(path)
}

/// The log file `summary` is written to: [`REPLAY_LOG`], unless the replay did
/// not reproduce the finding and ran another harness than the finding's own
/// ([`ran_another_harness`]); that run, with a harness passed to compare or a
/// rebuild, says nothing about the finding's own harness, so it goes to
/// [`OTHER_HARNESS_REPLAY_LOG`].
fn replay_log_name(finding_dir: &Path, summary: &ReplaySummary) -> &'static str {
    let another = summary.verdict != "match"
        && summary
            .harness
            .as_ref()
            .is_some_and(|harness| ran_another_harness(finding_dir, harness));
    if another {
        OTHER_HARNESS_REPLAY_LOG
    } else {
        REPLAY_LOG
    }
}

/// Whether `harness` is not the finding's own: its sha256 is not the build
/// the finding records or, for a finding that records none, it is not the
/// harness the finding names ([`recorded_harness`]). A finding whose harness
/// cannot be told counts its replay as its own.
fn ran_another_harness(finding_dir: &Path, harness: &HarnessSummary) -> bool {
    if let Some(matches) = harness.sha256_matches {
        return !matches;
    }
    let Ok(recorded) = recorded_harness(finding_dir) else {
        return false;
    };
    let ran = Path::new(&harness.path);
    match (std::fs::canonicalize(&recorded), std::fs::canonicalize(ran)) {
        (Ok(recorded), Ok(ran)) => recorded != ran,
        _ => false,
    }
}

/// `bytes` as text, keeping its first [`REPLAY_LOG_HEAD`] and last
/// [`REPLAY_LOG_TAIL`] bytes and marking what was cut between them.
fn bounded_stream(bytes: &[u8]) -> String {
    if bytes.len() <= REPLAY_LOG_HEAD + REPLAY_LOG_TAIL {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let cut = bytes.len() - REPLAY_LOG_HEAD - REPLAY_LOG_TAIL;
    format!(
        "{}\n[... {cut} bytes not kept ...]\n{}",
        String::from_utf8_lossy(&bytes[..REPLAY_LOG_HEAD]),
        String::from_utf8_lossy(&bytes[bytes.len() - REPLAY_LOG_TAIL..])
    )
}

/// After a replay: stamp `last_seen` when it reproduced (`history` is the
/// command recorded with it), and rebuild results/ when that or a written
/// replay log changed the finding dir, so the index and attestation describe
/// the files on disk.
fn settle_finding(finding_dir: &Path, history: Option<&str>, log_written: bool) {
    // A read-only evidence tree must not fail the replay.
    let touched = history
        .is_some_and(|history| corpus::finding::touch_last_seen(finding_dir, history).is_ok());
    if touched || log_written {
        refresh_results(finding_dir);
    }
}

fn signature_text(signature: &Value) -> String {
    let field = |key: &str| {
        signature
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("<none>")
            .to_owned()
    };
    format!(
        "recorded {} replayed {}",
        field("recorded"),
        field("replayed")
    )
}

/// The first 16 characters of a hash. The value can come from a hand-edited
/// finding.json, so it is cut by character, never inside one.
fn short_hash(hash: &str) -> &str {
    let end = hash
        .char_indices()
        .nth(16)
        .map_or(hash.len(), |(index, _)| index);
    &hash[..end]
}

/// Print a summary: JSON on stdout, or the status line and summary (stdout for
/// a MATCH, stderr for a MISMATCH or an UNVERIFIED replay, as the status line
/// always was), then the harness output when asked for.
/// `captured` is the harness's (stdout, stderr), or why there is none.
fn emit(summary: &ReplaySummary, output: OutputMode, captured: Result<(&[u8], &[u8]), &str>) {
    if output.json {
        match serde_json::to_string_pretty(summary) {
            Ok(text) => println!("{text}"),
            Err(error) => bhfeprintln!("error: serialize replay result: {error}"),
        }
        return;
    }
    let mut lines = render_text(summary);
    if let Some(arguments) = &summary.arguments {
        lines.extend(arguments.lines());
    }
    if let Some(session) = &summary.debugger {
        lines.extend(session.lines());
    }
    for line in &lines {
        // The replayed report and the finding quote what the target printed.
        let line = crate::terminal_text::terminal_safe(line);
        if summary.verdict == "match" {
            println!("{line}");
        } else {
            bhfeprintln!("{line}");
        }
    }
    if output.show_output {
        match captured {
            Ok((stdout, stderr)) => print_harness_output(stdout, stderr),
            Err(reason) => bhfeprintln!("--- no harness output: {reason} ---"),
        }
    }
}

fn print_harness_output(stdout: &[u8], stderr: &[u8]) {
    for (name, bytes) in [("stderr", stderr), ("stdout", stdout)] {
        if bytes.is_empty() {
            continue;
        }
        bhfeprintln!("--- harness {name} ---");
        let text = crate::terminal_text::terminal_safe_block(&String::from_utf8_lossy(bytes));
        bhfeprint!("{text}");
        if !text.ends_with('\n') {
            bhfeprintln!();
        }
    }
}

fn read_finding(finding_dir: &Path) -> Result<Value, String> {
    let path = finding_dir.join("finding.json");
    std::fs::read(&path)
        .map_err(|error| format!("read {}: {error}", path.display()))
        .and_then(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|error| format!("read {}: {error}", path.display()))
        })
}

/// After a reproduction is recorded in `finding.json`, rebuild results/ when
/// the finding lives in a work dir with a results index, so findings.json's
/// evidence hashes and the attestation describe the files on disk.
fn refresh_results(finding_dir: &Path) {
    let Some(work) = corpus::layout::results_work_dir_for_finding(finding_dir) else {
        return;
    };
    if !corpus::layout::results_dir(&work)
        .join("findings.json")
        .is_file()
    {
        return;
    }
    if let Err(error) = results::rebuild(&work, &results::RebuildOptions::default()) {
        bhfeprintln!(
            "warning: results index not rebuilt after the replay: {error}; run 'bhf report' to \
             refresh it"
        );
    }
}

/// Printed when a replayed report has no frame naming a function and no
/// source position: the crash class still matched, but not where it happened.
pub(crate) const UNSYMBOLIZED_NOTE: &str =
    "the replayed report names no function or source position, so where it crashed was not \
     compared; the replay looks unsymbolized: put llvm-symbolizer on PATH or set \
     ASAN_SYMBOLIZER_PATH";

/// Why a replayed `report` names no crash location, for the note under an
/// UNVERIFIED verdict: a fatal signal printed no sanitizer report, the
/// harness binary is `stripped`, the `<SAN>_OPTIONS` value the harness
/// received (`child_options`) turned symbolization off, or else (most often)
/// no symbolizer was found.
pub(crate) fn unlocated_report_note(
    report: &corpus::SanitizerReport,
    stripped: bool,
    child_options: &[(&str, Option<String>)],
) -> String {
    if report.sanitizer.is_none() {
        let signal = report
            .check
            .clone()
            .unwrap_or_else(|| "a fatal signal".to_owned());
        return format!(
            "the replay crashed with {signal} and printed no sanitizer report, so where it \
             crashed was not compared"
        );
    }
    if stripped {
        return "the harness binary is stripped; replay a build with symbols".to_owned();
    }
    let symbolize_off = |options: &str| {
        options
            .split(':')
            .rev()
            .find_map(|item| item.trim().strip_prefix("symbolize="))
            .is_some_and(|value| matches!(value.trim(), "0" | "false"))
    };
    if let Some((variable, _)) = child_options
        .iter()
        .find(|(_, value)| value.as_deref().is_some_and(symbolize_off))
    {
        return format!(
            "{variable} as the harness received it sets symbolize=0, so the report names no \
             function or source position"
        );
    }
    UNSYMBOLIZED_NOTE.to_owned()
}

/// The notes under an UNVERIFIED verdict: why each location field could not
/// be compared. `child_env` is what the harness was given on top of the
/// inherited environment.
fn unverified_notes(
    comparison: &crash_identity::Comparison,
    report: &corpus::SanitizerReport,
    harness: &Path,
    child_env: &[(String, String)],
) -> Vec<String> {
    let mut notes = Vec::new();
    let build = match comparison.same_binary {
        Some(true) => "",
        Some(false) => " and this harness's sha256 differs from the recorded build",
        None => " and no build sha256 to check this harness against",
    };
    for field in comparison.not_compared_fields().split(',') {
        match field {
            "location" => notes.push(format!(
                "the finding records no crash location (no frames, sink, site or pc){build}, \
                 so this run cannot show it is the recorded crash; replay the recorded build"
            )),
            "pc" if report.pc_offset.is_none() => notes.push(
                "the finding records where it faulted as a pc offset, and the replay printed \
                 none (bhf's driver prints one for a fatal signal in a build without a \
                 sanitizer runtime)"
                    .to_owned(),
            ),
            "pc" => notes.push(format!(
                "the finding records where it faulted as a pc offset in the recorded build{build}, \
                 so the offsets were not compared"
            )),
            "sink" | "site" => {
                let stripped = crate::runner::elf_has_symbols(harness) == Some(false);
                // The value the harness got: the last one bhf set
                // (Command::env is last-wins), else the inherited one.
                let child_options: Vec<(&str, Option<String>)> = ["ASAN_OPTIONS", "UBSAN_OPTIONS"]
                    .into_iter()
                    .map(|key| {
                        let set = child_env
                            .iter()
                            .rev()
                            .find(|(name, _)| name == key)
                            .map(|(_, value)| value.clone());
                        (key, set.or_else(|| std::env::var(key).ok()))
                    })
                    .collect();
                let note = unlocated_report_note(report, stripped, &child_options);
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
            _ => {}
        }
    }
    notes
}

/// Exit code of a replay that is not a reproduction although nothing differs.
pub(crate) const EXIT_UNVERIFIED: i32 = 4;

/// What a replay lane that does not run a C/C++ or Ada harness found: session,
/// collector, transport and binary findings. [`finish_lane`] prints it the way
/// it prints a harness replay, records a match and keeps results/ current.
#[derive(Debug, Default)]
pub(crate) struct LaneReplay {
    /// `binary`, `rehost`, `session`, `collector` or `transport`.
    pub(crate) lane: &'static str,
    pub(crate) matched: bool,
    /// The evidence matched, but nothing replayed the finding's input (it has
    /// none): exit 4, and no match is recorded.
    pub(crate) unverified: bool,
    /// `MATCH`, or the lane's `MISMATCH ...` line.
    pub(crate) status_line: String,
    /// What was compared.
    pub(crate) compared: String,
    /// Why it did not match, one line each.
    pub(crate) differences: Vec<String>,
    /// Further labelled summary lines.
    pub(crate) details: Vec<Detail>,
    /// How the replayed process ended, when the lane ran one.
    pub(crate) exit: Option<ExitSummary>,
    /// The process's (stdout, stderr), when the lane ran one and kept them.
    pub(crate) output: Option<(Vec<u8>, Vec<u8>)>,
    /// The target binary the lane ran, with its input mode.
    pub(crate) binary: Option<(PathBuf, String)>,
    /// The `history` command a match is recorded under.
    pub(crate) history: &'static str,
}

/// Print a lane's result (a summary, or `--json`), stamp `last_seen` on a
/// match and rebuild results/ so its hashes and attestation stay current.
/// Exit codes: 0 = MATCH, 3 = MISMATCH, 4 = UNVERIFIED, 1 = error.
pub(crate) fn finish_lane(
    finding_dir: &Path,
    lane: Result<LaneReplay, String>,
    output: OutputMode,
) -> i32 {
    let lane = match lane {
        Ok(lane) => lane,
        Err(error) => return report_error(&output, finding_dir, &error),
    };
    let raw = read_finding(finding_dir).unwrap_or(Value::Null);
    // A sanitized binary target prints a sanitizer report.
    let report = lane
        .output
        .as_ref()
        .and_then(|(_, stderr)| corpus::parse_sanitizer_report(&String::from_utf8_lossy(stderr)));
    let summary = ReplaySummary {
        schema_version: REPLAY_SCHEMA,
        verdict: match (lane.matched, lane.unverified) {
            (true, false) => "match",
            (_, true) => "unverified",
            (false, false) => "mismatch",
        },
        finding: finding_ref(finding_dir),
        lane: Some(lane.lane),
        recorded_rule: raw
            .get("rule_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        recorded_sink: crash_identity::recorded_sink(&raw),
        compared: Vec::new(),
        compared_line: lane.compared,
        differences: lane.differences,
        notes: Vec::new(),
        crash: report.as_ref().map(crash_summary),
        signature: None,
        exceptions: None,
        details: lane.details,
        exit: lane.exit,
        harness: lane.binary.as_ref().map(|(path, mode)| {
            binary_summary(
                &raw,
                path,
                format!("binary, {mode}"),
                "the input mode the finding recorded".to_owned(),
            )
        }),
        testcase: testcase_summary(&finding_dir.join("testcase.bin")),
        output: lane
            .output
            .as_ref()
            .filter(|_| output.show_output)
            .map(|(stdout, stderr)| OutputCapture {
                stdout: String::from_utf8_lossy(stdout).into_owned(),
                stderr: String::from_utf8_lossy(stderr).into_owned(),
            }),
        arguments: output.show_args.then(|| {
            ArgumentsReport::unavailable(format!(
                "a {} replay runs no generated C/C++ harness",
                lane.lane
            ))
        }),
        debugger: None,
        replay_log: None,
        status_line: lane.status_line,
    };
    let captured = match &lane.output {
        Some((stdout, stderr)) => Ok((stdout.as_slice(), stderr.as_slice())),
        None if lane.binary.is_some() => Err("the target's output was not kept"),
        None => Err("this replay runs no local harness"),
    };
    let mut summary = summary;
    let log = write_replay_log(
        finding_dir,
        &summary,
        captured.ok(),
        captured.err().unwrap_or_default(),
    );
    let reproduced = lane.matched && !lane.unverified;
    settle_finding(
        finding_dir,
        reproduced.then_some(lane.history),
        log.is_some(),
    );
    summary.replay_log = log.map(|path| path.display().to_string());
    emit(&summary, output, captured);
    match (lane.matched, lane.unverified) {
        (true, false) => 0,
        (_, true) => 4,
        (false, false) => 3,
    }
}

/// Reproduce a C/C++ finding: run the recorded testcase (argv[1] for
/// libFuzzer and bhf driver harnesses, stdin for AFL) and compare the crash it
/// reports with the finding's rule, kind, signal and sink (or reported site,
/// or faulting pc). Exit codes: 0 = MATCH, 3 = MISMATCH, 4 = UNVERIFIED
/// (nothing differs, but where it crashed was not compared, so nothing is
/// recorded), 1 = error.
pub(crate) fn replay_c(
    finding_dir: &Path,
    runner: &HarnessRunner,
    input: CInput,
    detection: &Detection,
    output: OutputMode,
    debugger: Option<&crate::replay_debugger::Debugger>,
) -> i32 {
    let raw = match read_finding(finding_dir) {
        Ok(raw) => raw,
        Err(error) => return report_error(&output, finding_dir, &error),
    };
    let Some(recorded_rule) = raw
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        let error = format!(
            "finding {} has no rule_id; cannot replay a C/C++ crash without a baseline",
            finding_dir.join("finding.json").display()
        );
        return report_error(&output, finding_dir, &error);
    };
    let testcase_path = finding_dir.join("testcase.bin");
    let mut trace_env: Vec<(String, String)> = if output.show_args {
        vec![(
            corpus::decoded_args::TRACE_ARGS_ENV.to_owned(),
            "1".to_owned(),
        )]
    } else {
        Vec::new()
    };
    // An oracle, assertion or capability finding is shown again by what the
    // replay does, which the runtrace shim records.
    let recorded_oracle = crate::replay_oracle::Recorded::from_finding(&raw);
    let runtrace_log = match recorded_oracle
        .as_ref()
        .map(|_| crate::replay_oracle::RuntraceLog::create())
        .transpose()
    {
        Ok(log) => log,
        Err(error) => return report_error(&output, finding_dir, &error),
    };
    if let Some(log) = &runtrace_log {
        trace_env.push((
            "BHF_RUNTRACE_LOG".to_owned(),
            log.path().display().to_string(),
        ));
    }
    let run = match run_c_testcase_with_env(
        &raw,
        runner,
        input,
        &testcase_path,
        REPLAY_TIMEOUT,
        &trace_env,
    ) {
        Ok(run) => run,
        Err(error) => return report_error(&output, finding_dir, &error),
    };
    let mut report = run.report_for(&raw);
    let source_dirs = harness_source_dirs(
        Some(finding_dir),
        &raw,
        runner.harness_path(),
        Some(detection),
    );
    let arguments = output.show_args.then(|| {
        let input = std::fs::read(&testcase_path).ok();
        ArgumentsReport::from_run(
            runner.harness_path(),
            is_passthrough_harness(&source_dirs),
            &run.stderr,
            report.as_ref(),
            input.as_deref(),
        )
    });
    let harness_info = harness_summary(&raw, runner.harness_path(), detection);
    let same_binary = harness_info.sha256_matches;
    let mut comparison = report
        .as_ref()
        .map(|report| crash_identity::compare_with(&raw, report, same_binary))
        .unwrap_or_default();
    let mut notes = Vec::new();
    // The recorded build's report printed without a symbolizer: resolve its
    // module offsets here and compare again.
    if same_binary == Some(true) && comparison.location_not_compared() {
        if let Some((symbolized, comparison_again, tool)) =
            symbolize_and_compare(&raw, &run.stderr, same_binary)
        {
            notes.push(format!(
                "the replayed report was unsymbolized; replay symbolized it with {tool} against \
                 the recorded build"
            ));
            report = Some(symbolized);
            comparison = comparison_again;
        }
    }
    let crash_verdict = if report.is_some() {
        comparison.verdict()
    } else {
        crash_identity::Verdict::Mismatch
    };
    // A finding that is not a crash is the oracle hit or capability it
    // records; a crash filed as the format-string bug is its crash, or else
    // the format-string oracle at its call.
    let observed = recorded_oracle.as_ref().and_then(|recorded| {
        let events = runtrace_log
            .as_ref()
            .map(crate::replay_oracle::RuntraceLog::events)
            .unwrap_or_default();
        let observed = crate::replay_oracle::observe(
            recorded,
            &events,
            &String::from_utf8_lossy(&run.stderr),
            &testcase_path,
        );
        let decides = !recorded.is_crash()
            || (crash_verdict == crash_identity::Verdict::Mismatch && observed.reproduced());
        decides.then_some(observed)
    });
    let verdict = match &observed {
        Some(observed) if observed.reproduced() => crash_identity::Verdict::Match,
        Some(_) => crash_identity::Verdict::Mismatch,
        None => crash_verdict,
    };
    if let Some(observed) = &observed {
        comparison = crash_identity::Comparison {
            checks: observed.checks.clone(),
            same_binary,
        };
        notes.extend(observed.note.clone());
    }
    let reproduced = verdict == crash_identity::Verdict::Match;
    let actual = match (observed.as_ref().map(|o| o.actual.as_deref()), &report) {
        (Some(Some(rule)), _) => rule.to_owned(),
        (None, Some(report)) => report.rule_id.to_owned(),
        _ if run.timed_out => "<timeout>".to_owned(),
        _ => "<none>".to_owned(),
    };
    let status_line = match verdict {
        crash_identity::Verdict::Match => "MATCH".to_owned(),
        crash_identity::Verdict::Unverified => format!(
            "UNVERIFIED recorded={recorded_rule} actual={actual} not_compared={}",
            comparison.not_compared_fields()
        ),
        crash_identity::Verdict::Mismatch if report.is_some() || observed.is_some() => format!(
            "MISMATCH recorded={recorded_rule} actual={actual} differs={}",
            comparison.differing_fields()
        ),
        crash_identity::Verdict::Mismatch => {
            format!("MISMATCH recorded={recorded_rule} actual={actual}")
        }
    };
    let mut differences = comparison.difference_lines();
    if report.is_none() && observed.is_none() {
        differences.push(if run.timed_out {
            format!(
                "no crash: the harness was still running after {}s and was killed",
                REPLAY_TIMEOUT.as_secs()
            )
        } else {
            format!("no crash: {}", run.exit().text)
        });
        if crate::leak_check::was_refused(&String::from_utf8_lossy(&run.stderr)) {
            notes.push(crate::leak_check::NOTE.to_owned());
        }
    }
    if let (crash_identity::Verdict::Unverified, Some(report)) = (verdict, &report) {
        notes.extend(unverified_notes(
            &comparison,
            report,
            runner.harness_path(),
            &run.env,
        ));
    }
    if let Some(note) = finding_format_note_for(&raw, runner.harness_path(), detection) {
        notes.push(note);
    }
    let debugger = debugger.map(|debugger| {
        let breakpoint = debugger_breakpoint(&source_dirs, &raw);
        let mut session = crate::replay_debugger::run(
            debugger,
            runner.harness_path(),
            &testcase_path,
            input == CInput::Stdin,
            breakpoint.as_ref().map(|(function, _)| function.as_str()),
            is_leak_finding(&raw),
            &replay_env(&raw, runner, input),
        );
        if let Some((function, Breakpoint::RecordedSink)) = &breakpoint {
            session.notes.insert(
                0,
                format!(
                    "breaking at the recorded sink {function} (the harness records no target \
                     function)"
                ),
            );
        }
        let sandbox = runner.sandbox_metadata();
        if sandbox.mode != "none" {
            session.notes.push(format!(
                "the replay ran under the {} sandbox; the debugger session runs the harness \
                 without it",
                sandbox.mode
            ));
        }
        session
    });
    let summary = ReplaySummary {
        schema_version: REPLAY_SCHEMA,
        verdict: verdict.as_str(),
        finding: finding_ref(finding_dir),
        lane: None,
        recorded_rule: Some(recorded_rule),
        recorded_sink: crash_identity::recorded_sink(&raw),
        compared_line: comparison.compared_line(),
        compared: comparison.checks.clone(),
        differences,
        notes,
        crash: report.as_ref().map(crash_summary),
        signature: None,
        exceptions: None,
        details: Vec::new(),
        exit: Some(run.exit()),
        harness: Some(harness_info),
        testcase: testcase_summary(&testcase_path),
        output: output.show_output.then(|| OutputCapture {
            stdout: String::from_utf8_lossy(&run.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&run.stderr).into_owned(),
        }),
        arguments,
        debugger,
        replay_log: None,
        status_line,
    };
    let mut summary = summary;
    let log = write_replay_log(finding_dir, &summary, Some((&run.stdout, &run.stderr)), "");
    let history = replay_backend(runner);
    settle_finding(
        finding_dir,
        reproduced.then_some(history.as_str()),
        log.is_some(),
    );
    summary.replay_log = log.map(|path| path.display().to_string());
    emit(&summary, output, Ok((&run.stdout, &run.stderr)));
    match verdict {
        crash_identity::Verdict::Match => 0,
        crash_identity::Verdict::Mismatch => 3,
        crash_identity::Verdict::Unverified => EXIT_UNVERIFIED,
    }
}

/// Symbolize an unsymbolized report of the recorded build (see
/// [`crate::offline_symbolize`]) and compare it again: the symbolized report,
/// its comparison and the symbolizer's name, when the location could now be
/// compared.
fn symbolize_and_compare(
    raw: &Value,
    stderr: &[u8],
    same_binary: Option<bool>,
) -> Option<(corpus::SanitizerReport, crash_identity::Comparison, String)> {
    let symbolizer = crate::offline_symbolize::find()?;
    let stderr = String::from_utf8_lossy(stderr);
    let text = crate::offline_symbolize::symbolize_report(&stderr, &symbolizer)?;
    let mut report = corpus::parse_sanitizer_report(&text)?;
    crate::auto::cobol_oracle::attribute_report(raw, &mut report, &stderr);
    let comparison = crash_identity::compare_with(raw, &report, same_binary);
    (!comparison.location_not_compared()).then(|| (report, comparison, symbolizer.name()))
}

/// Where a debugger session's first breakpoint came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Breakpoint {
    /// The function the harness calls, from its generation metadata.
    TargetFunction,
    /// The finding's recorded sink, for a harness whose metadata names no
    /// target (one generated by an older bhf).
    RecordedSink,
}

/// The function a debugger session breaks at first: the harness's target
/// function from its generation metadata (beside the binary, beside the
/// driver source, in the finding's harness dirs: `source_dirs`), else the
/// function of the finding's recorded sink.
fn debugger_breakpoint(source_dirs: &[PathBuf], raw: &Value) -> Option<(String, Breakpoint)> {
    source_dirs
        .iter()
        .find_map(|dir| crate::generate_harness::recorded_target_function(dir))
        .map(|function| (function, Breakpoint::TargetFunction))
        .or_else(|| {
            crash_identity::recorded_sink_function(raw)
                .map(|function| (function, Breakpoint::RecordedSink))
        })
}

/// Reproduce a libFuzzer-protocol C/C++ finding with default output.
#[cfg(all(test, unix))]
fn replay_c_libfuzzer(finding_dir: &Path, runner: &HarnessRunner) -> i32 {
    let detection = Detection {
        protocol: HarnessProtocol::LibFuzzerSingleInput,
        basis: crate::protocol_detect::ProtocolBasis::Default,
    };
    replay_c(
        finding_dir,
        runner,
        CInput::ArgvFile,
        &detection,
        OutputMode::default(),
        None,
    )
}

/// Reproduce an Ada (event-log) finding by its handler signature, and say
/// what the finding recorded and what the replay raised: each exception's
/// name, message, raise site and handler.
fn replay_ada(
    finding_dir: &Path,
    runner: &HarnessRunner,
    detection: &Detection,
    output: OutputMode,
) -> i32 {
    let raw = read_finding(finding_dir).unwrap_or(Value::Null);
    let started = Instant::now();
    let line_maps = ada_line_maps(finding_dir, runner.harness_path());
    let replayed = replay_min::replay_report_with_runner(finding_dir, runner, &line_maps);
    // replay_min returns a result only for a harness that exited 0 (any other
    // exit is an error), so a result's exit status is 0; the time covers the
    // run and reading back its event log.
    let exit = ExitSummary::process(Some(0), None, None, started.elapsed());
    let report = match replayed {
        Ok(report) => report,
        Err(error) => {
            let mut message = error_chain(&error);
            if detection.protocol == HarnessProtocol::StdinEventLog {
                message.push_str(&format!(
                    ". The harness was run as an Ada stdin harness ({}); if it is a C/C++ \
                         harness, pass the binary next to its main.c/main.cpp with --harness, or \
                         rebuild it with this bhf",
                    detection.basis.describe()
                ));
            }
            return report_error(&output, finding_dir, &message);
        }
    };
    let recorded_hex = report.recorded_signature.hex();
    let deciding = report.deciding();
    let (verdict, status_line, signature, mut differences) = match &report.result {
        replay_min::ReplayResult::Match => (
            "match",
            "MATCH".to_owned(),
            json!({"recorded": recorded_hex, "replayed": recorded_hex}),
            Vec::new(),
        ),
        replay_min::ReplayResult::Mismatch { actual, .. } => {
            let actual = actual
                .map(|signature| signature.hex())
                .unwrap_or_else(|| "<none>".to_owned());
            (
                "mismatch",
                format!("MISMATCH recorded={recorded_hex} actual={actual}"),
                json!({"recorded": recorded_hex, "replayed": actual}),
                vec![format!(
                    "signature: recorded {recorded_hex}, replayed {actual}"
                )],
            )
        }
    };
    if verdict == "mismatch" {
        if let Some(recorded) = &report.recorded {
            differences.extend(exception_differences(recorded, deciding));
        }
    }
    let mut details = Vec::new();
    match deciding {
        Some(raised) => details.push(Detail::new("handled", raised.handled_text())),
        None => details.push(Detail::new(
            "crash",
            "none: the replayed run raised no exception its event log reports",
        )),
    }
    for other in report
        .replayed
        .iter()
        .filter(|raised| !deciding.is_some_and(|deciding| std::ptr::eq(*raised, deciding)))
        .take(ADA_EXTRA_EXCEPTIONS)
    {
        details.push(Detail::new("also", exception_line(other)));
        details.push(Detail::new("", other.where_text()));
    }
    match &report.recorded {
        Some(recorded) => {
            details.push(Detail::new("recorded", exception_line(recorded)));
            details.push(Detail::new("", recorded.where_text()));
        }
        None => details.push(Detail::new(
            "recorded",
            "finding.json records only the signature, not the exception",
        )),
    }
    let testcase_path = finding_dir.join("testcase.bin");
    let summary = ReplaySummary {
        schema_version: REPLAY_SCHEMA,
        verdict,
        finding: finding_ref(finding_dir),
        recorded_rule: raw
            .get("rule_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        lane: None,
        recorded_sink: crash_identity::recorded_sink(&raw),
        compared: Vec::new(),
        compared_line: "event-log signature".to_owned(),
        differences,
        notes: Vec::new(),
        crash: deciding.map(exception_crash),
        signature: Some(signature),
        exceptions: Some(ExceptionReport {
            recorded: report.recorded.clone(),
            replayed: report.replayed.clone(),
        }),
        details,
        exit: Some(exit),
        harness: Some(harness_summary(&raw, runner.harness_path(), detection)),
        testcase: testcase_summary(&testcase_path),
        output: None,
        arguments: output
            .show_args
            .then(|| ArgumentsReport::unavailable("an Ada harness has no argument trace")),
        debugger: None,
        replay_log: None,
        status_line,
    };
    let mut summary = summary;
    let log = write_replay_log(
        finding_dir,
        &summary,
        None,
        "an Ada harness reports through its event log, which is summarized above",
    );
    let history = replay_backend(runner);
    settle_finding(
        finding_dir,
        (verdict == "match").then_some(history.as_str()),
        log.is_some(),
    );
    summary.replay_log = log.map(|path| path.display().to_string());
    emit(
        &summary,
        output,
        Err("an Ada harness reports through its event log, which replay compares"),
    );
    if verdict == "match" {
        0
    } else {
        3
    }
}

/// Replayed exceptions listed beside the one the verdict rests on.
const ADA_EXTRA_EXCEPTIONS: usize = 3;

/// The line maps that put an Ada harness's instrumented lines back on the
/// source: `src_instrumented/` of the work dir the harness sits in, since the
/// replayed messages are its own, or else of the finding's work dir. The
/// recorded side needs none: finding.json was mapped when it was written.
fn ada_line_maps(finding_dir: &Path, harness: &Path) -> corpus::SourceLineMaps {
    [
        crate::protocol_detect::work_dir_for_harness(harness),
        corpus::layout::work_dir_for_finding(finding_dir),
    ]
    .into_iter()
    .flatten()
    .map(|work| corpus::SourceLineMaps::load(&work.join("src_instrumented")))
    .find(|maps| !maps.is_empty())
    .unwrap_or_default()
}

fn classification_label(classification: corpus::Classification) -> &'static str {
    match classification {
        corpus::Classification::Unhandled => "unhandled",
        corpus::Classification::SwallowedPredefined => "swallowed_predefined",
        corpus::Classification::SwallowedUser => "swallowed_user",
        corpus::Classification::ExplicitRaise => "explicit_raise",
    }
}

/// The rule an exception gives a finding, as the fuzz lane derives it.
fn exception_rule(raised: &replay_min::RaisedException) -> String {
    finding_rules::derive_rule_id(
        Some(classification_label(raised.classification)),
        Some(&raised.name),
    )
    .map_or_else(|| raised.name.clone(), str::to_owned)
}

/// `RULE kind: NAME: message`, the form of a summary's crash line.
fn exception_line(raised: &replay_min::RaisedException) -> String {
    format!(
        "{} {}: {}",
        exception_rule(raised),
        classification_label(raised.classification),
        raised.what()
    )
}

/// The replayed exception as a crash: its rule and classification, what was
/// raised, and where (the summary's reported site).
fn exception_crash(raised: &replay_min::RaisedException) -> CrashSummary {
    CrashSummary {
        rule: exception_rule(raised),
        kind: classification_label(raised.classification).to_owned(),
        sanitizer: None,
        message: raised.what(),
        sink: None,
        location: raised.raised_at.clone(),
        frames: Vec::new(),
        access: None,
        access_text: None,
        allocated: Vec::new(),
    }
}

/// What differs between the exception the finding records and the one the
/// replay raised (`None`: it raised none).
fn exception_differences(
    recorded: &replay_min::RaisedException,
    replayed: Option<&replay_min::RaisedException>,
) -> Vec<String> {
    let Some(replayed) = replayed else {
        return vec![format!(
            "exception: recorded {}, the replay raised none",
            recorded.name
        )];
    };
    let site = |site: &Option<String>, none: &str| site.clone().unwrap_or_else(|| none.to_owned());
    let mut differences = Vec::new();
    if !recorded.name.eq_ignore_ascii_case(&replayed.name) {
        differences.push(format!(
            "exception: recorded {}, replayed {}",
            recorded.name, replayed.name
        ));
    }
    if recorded.raised_at != replayed.raised_at {
        differences.push(format!(
            "raised at: recorded {}, replayed {}",
            site(&recorded.raised_at, "an unknown location"),
            site(&replayed.raised_at, "an unknown location")
        ));
    }
    if recorded.handled_at != replayed.handled_at {
        differences.push(format!(
            "handled at: recorded {}, replayed {}",
            site(&recorded.handled_at, "no handler"),
            site(&replayed.handled_at, "no handler")
        ));
    }
    if recorded.classification != replayed.classification {
        differences.push(format!(
            "classification: recorded {}, replayed {}",
            classification_label(recorded.classification),
            classification_label(replayed.classification)
        ));
    }
    if recorded.target_id != replayed.target_id {
        differences.push(format!(
            "target: recorded {}, replayed {}",
            recorded.target_id, replayed.target_id
        ));
    }
    if recorded.last_breadcrumb != replayed.last_breadcrumb {
        differences.push(format!(
            "last breadcrumb: recorded {}, replayed {}",
            recorded.last_breadcrumb, replayed.last_breadcrumb
        ));
    }
    differences
}

/// Spawn a freshly-written harness, retrying the two transient failures that make
/// an `exec` of a just-created executable fail.
///
/// `ETXTBSY` is the real one: the kernel refuses to exec a file still open for
/// writing anywhere, so building (or copying) a harness and immediately replaying
/// it races the writer's descriptor being closed. It is load- and
/// filesystem-dependent, which is why it surfaced as an occasional CI failure and
/// never locally — `replay` exiting 1 with a bare "spawn ...: Text file busy",
/// which reads like a broken harness rather than a race. `EAGAIN` covers a
/// transient fork failure when the box is briefly out of process slots, which a
/// loaded sweep machine does hit.
///
/// Both mean "try again in a moment", not "this cannot run", so both are retried.
fn spawn_harness(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(25);
    const RETRIES: usize = 40; // ~1s total, far longer than either window lasts
    for _ in 0..RETRIES {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) => {
                if !transient_spawn_failure(&error) {
                    return Err(error);
                }
                std::thread::sleep(RETRY_DELAY);
            }
        }
    }
    command.spawn()
}

/// Whether a spawn failure is one of the two "try again in a moment" kinds.
///
/// Matched through `ErrorKind` rather than raw errno so this compiles on every
/// target — `libc` is not available on the MSVC build, which is how the first
/// attempt at this broke the Windows job.
fn transient_spawn_failure(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ExecutableFileBusy | std::io::ErrorKind::WouldBlock
    )
}

#[cfg(all(test, unix))]
mod silent_abort_tests {
    use super::replay_c_libfuzzer;
    use replay_min::HarnessRunner;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    /// A silent abort recorded with no crash location is reproduced by a run
    /// of the recorded build; without a recorded build it is unverified.
    #[test]
    fn libfuzzer_replay_matches_silent_abort_finding() {
        let root = tempdir().expect("tempdir");
        let finding = root.path().join("finding");
        fs::create_dir(&finding).expect("finding dir");
        fs::write(finding.join("testcase.bin"), b"crash").expect("testcase");

        let harness = root.path().join("abort.sh");
        fs::write(&harness, "#!/bin/sh\nkill -ABRT $$\n").expect("harness");
        let mut permissions = fs::metadata(&harness).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&harness, permissions).expect("chmod");

        fs::write(finding.join("finding.json"), r#"{"rule_id":"BHF-210"}"#).expect("finding");
        assert_eq!(
            replay_c_libfuzzer(&finding, &HarnessRunner::direct(harness.clone())),
            super::EXIT_UNVERIFIED
        );
        let recorded = serde_json::json!({
            "rule_id": "BHF-210",
            "build": {"binary": {"sha256": super::sha256_file(&harness).unwrap()}},
        });
        fs::write(finding.join("finding.json"), recorded.to_string()).expect("finding");
        assert_eq!(
            replay_c_libfuzzer(&finding, &HarnessRunner::direct(harness.clone())),
            0
        );
    }

    #[test]
    fn libfuzzer_replay_rejects_diagnosed_abort() {
        let root = tempdir().expect("tempdir");
        let finding = root.path().join("finding");
        fs::create_dir(&finding).expect("finding dir");
        fs::write(finding.join("finding.json"), r#"{"rule_id":"BHF-210"}"#).expect("finding");
        fs::write(finding.join("testcase.bin"), b"reject").expect("testcase");

        let harness = root.path().join("assert.sh");
        fs::write(
            &harness,
            "#!/bin/sh\necho 'Assertion value failed.' >&2\nkill -ABRT $$\n",
        )
        .expect("harness");
        let mut permissions = fs::metadata(&harness).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&harness, permissions).expect("chmod");

        assert_eq!(
            replay_c_libfuzzer(&finding, &HarnessRunner::direct(harness.clone())),
            3
        );
    }

    /// A stdin harness that never reads an input larger than the pipe
    /// buffer is still killed after the timeout.
    #[test]
    fn a_stdin_harness_that_ignores_its_input_times_out() {
        let root = tempdir().expect("tempdir");
        let harness = root.path().join("sleeper.sh");
        fs::write(&harness, "#!/bin/sh\nexec sleep 30\n").expect("harness");
        fs::set_permissions(&harness, fs::Permissions::from_mode(0o755)).expect("chmod");
        let testcase = root.path().join("testcase.bin");
        fs::write(&testcase, vec![b'A'; 1 << 20]).expect("testcase");
        let started = std::time::Instant::now();
        let run = super::run_c_harness(
            &HarnessRunner::direct(harness),
            super::CInput::Stdin,
            &testcase,
            std::time::Duration::from_millis(300),
            &[],
            None,
        )
        .expect("run");
        assert!(run.timed_out);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// An executable `/bin/sh` script named `name` in `dir`.
    fn script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    /// What a sandbox's launcher does with its command line.
    const LAUNCH: &str =
        "while [ $# -gt 0 ] && [ \"$1\" != -- ]; do shift; done; shift; \"$@\"; exit $?";

    /// Run `runner`'s harness on a testcase in `dir`.
    fn run_in(dir: &std::path::Path, runner: &HarnessRunner) -> super::CRun {
        let testcase = dir.join("testcase.bin");
        fs::write(&testcase, "input").expect("testcase");
        let input = super::CInput::ArgvFile;
        let timeout = std::time::Duration::from_secs(10);
        super::run_c_harness(runner, input, &testcase, timeout, &[], None).expect("run")
    }

    /// A harness that a signal kills in a sandbox crashed as it does without
    /// one. One that runs by itself and exits with status 139 did not.
    #[test]
    fn a_crash_in_a_sandbox_is_one_by_signal() {
        let root = tempdir().expect("tempdir");
        let root = root.path();
        let sandbox = replay_min::SandboxConfig::bubblewrap(script(root, "bwrap", LAUNCH));
        let crash = HarnessRunner::direct(script(root, "crash.sh", "kill -SEGV $$"));
        let crashed = run_in(root, &crash.with_sandbox(sandbox));
        assert_eq!(super::exit_parts(crashed.status), (None, Some(11)));
        assert!(crashed.report().is_some());

        let exited = run_in(
            root,
            &HarnessRunner::direct(script(root, "exit.sh", "exit 139")),
        );
        assert_eq!(super::exit_parts(exited.status), (Some(139), None));
        assert!(exited.report().is_none());
    }

    /// Firejail ends before it starts the harness when something else on the
    /// host is mounted at the wrong moment: that says nothing of the testcase.
    #[test]
    fn a_harness_that_firejail_did_not_start_is_run_again() {
        let root = tempdir().expect("tempdir");
        let root = root.path();
        let gives_up_once = format!(
            "case \"$*\" in *crash.sh*) if mkdir '{}' 2>/dev/null; then\n\
             echo 'Access error: uid 1000, last mount name:/ dir:/m type:overlay - invalid \
             read-only mount' >&2\n\
             echo 'Error: proc 7 cannot sync with peer: unexpected EOF' >&2\n\
             exit 1\n\
             fi;; esac\n{LAUNCH}",
            root.join("gave-up").display()
        );
        let sandbox = replay_min::SandboxConfig::firejail(script(root, "firejail", &gives_up_once));
        let crash = HarnessRunner::direct(script(root, "crash.sh", "kill -SEGV $$"));
        let crashed = run_in(root, &crash.with_sandbox(sandbox));
        assert!(root.join("gave-up").is_dir());
        assert_eq!(super::exit_parts(crashed.status), (None, Some(11)));
    }

    /// AddressSanitizer before LLVM 17 can find its heap's addresses taken. The
    /// process then ends in a segmentation fault before `main`, without a word,
    /// which says nothing of the testcase. A fault without a word of any other
    /// harness is the target's.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_harness_whose_asan_runtime_did_not_start_is_run_again() {
        let root = tempdir().expect("tempdir");
        let root = root.path();
        let harness = |name: &str, built_by: &str| {
            let source = root.join(format!("{name}.c"));
            let program = format!(
                "#include <signal.h>\n#include <stdio.h>\n#include <sys/stat.h>\n\
                 const char *const held[] = {{\"__asan_init\", \"{built_by}\"}};\n\
                 int main(void) {{\n\
                 if (mkdir(\"{}\", 0755) == 0) raise(SIGSEGV);\n\
                 fprintf(stderr, \"%s ran\\n\", held[0]);\n\
                 return 0;\n}}\n",
                root.join(format!("{name}.started")).display()
            );
            fs::write(&source, program).expect("source");
            let binary = root.join(name);
            let built = std::process::Command::new("cc")
                .arg(&source)
                .arg("-o")
                .arg(&binary)
                .output()
                .expect("run cc");
            assert!(built.status.success(), "{built:?}");
            HarnessRunner::direct(binary)
        };
        let old = run_in(
            root,
            &harness("old", "Ubuntu clang version 14.0.0-1ubuntu1.1"),
        );
        assert_eq!(super::exit_parts(old.status), (Some(0), None));
        assert_eq!(String::from_utf8_lossy(&old.stderr), "__asan_init ran\n");

        let new = run_in(root, &harness("new", "Ubuntu clang version 18.1.3"));
        assert_eq!(super::exit_parts(new.status), (None, Some(11)));
        assert!(new.report().is_some());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_accessed_parameter_line_says_how_the_buffer_was_matched() {
        let line = |basis: &str| {
            super::accessed_parameter_line(
                &serde_json::json!({"name": "buf", "offset": 5, "basis": basis}),
            )
        };
        assert_eq!(
            line("region_start"),
            "  the access hit parameter `buf`'s buffer, at offset 5"
        );
        assert_eq!(
            line("region_interior"),
            "  the access hit parameter `buf`'s buffer, which starts inside the region, at offset 5"
        );
        assert!(line("nearest_pointer").contains("5 byte(s) past parameter `buf`"));
    }

    /// Under qemu-user a sanitizer report must not abort (the emulator would
    /// dump its whole address space); natively it still does.
    #[test]
    fn an_emulated_replay_does_not_abort_on_a_report() {
        let raw = serde_json::json!({"rule_id": "BHF-201"});
        let last_abort = |env: &[(String, String)], key: &str| {
            env.iter().find(|(k, _)| k == key).and_then(|(_, value)| {
                value
                    .split(':')
                    .rev()
                    .find(|item| item.starts_with("abort_on_error="))
                    .map(str::to_owned)
            })
        };
        let qemu =
            replay_min::HarnessRunner::qemu_user("/usr/bin/qemu-aarch64", Vec::new(), "/w/main");
        let native = replay_min::HarnessRunner::direct("/w/main");
        for key in ["ASAN_OPTIONS", "UBSAN_OPTIONS"] {
            let env = super::replay_env(&raw, &qemu, super::CInput::ArgvFile);
            assert_eq!(
                last_abort(&env, key).as_deref(),
                Some("abort_on_error=0"),
                "{key}"
            );
            let env = super::replay_env(&raw, &native, super::CInput::ArgvFile);
            assert_eq!(
                last_abort(&env, key).as_deref(),
                Some("abort_on_error=1"),
                "{key}"
            );
        }
    }

    /// An interpreter or VM launcher harness replays without the runtrace
    /// shim, as it fuzzed: the CLR hangs under it until the replay times out.
    #[test]
    fn a_launcher_harness_replays_without_the_runtrace_shim() {
        let dir = crate::test_support::TestDir::new("replay-launcher-env");
        let raw = serde_json::json!({"rule_id": "BHF-201", "runtime_mode": {"pass": "empty"}});
        for marker in [
            "BHF_CS_LAUNCHER",
            "BHF_JVM_LAUNCHER",
            "BHF_JS_LAUNCHER",
            "BHF_PY_LAUNCHER",
        ] {
            let main = dir.join("main");
            std::fs::write(&main, format!("#!/bin/sh\n# {marker}\nexec dotnet run\n")).unwrap();
            let runner = replay_min::HarnessRunner::direct(&main);
            let env = super::replay_env(&raw, &runner, super::CInput::ArgvFile);
            assert!(
                !env.iter().any(|(key, _)| key == "LD_PRELOAD"),
                "{marker}: {env:?}"
            );
            assert!(env.contains(&("BHF_RUNTRACE_MODE".to_owned(), "empty".to_owned())));
        }
    }

    /// A replay, like a fuzz child, symbolizes a crash without the network
    /// debuginfod client: on a host whose `DEBUGINFOD_URLS` names a server,
    /// ASan's symbolizer would otherwise wait on it past the replay timeout.
    #[test]
    fn a_replay_symbolizes_without_debuginfod() {
        let raw = serde_json::json!({"rule_id": "BHF-201"});
        let native = replay_min::HarnessRunner::direct("/w/main");
        for input in [super::CInput::ArgvFile, super::CInput::Stdin] {
            let env = super::replay_env(&raw, &native, input);
            let hits: Vec<_> = env.iter().filter(|(k, _)| k == "DEBUGINFOD_URLS").collect();
            assert_eq!(hits, [&("DEBUGINFOD_URLS".to_owned(), String::new())]);
        }
    }

    #[test]
    fn the_exit_text_names_a_trap() {
        let exit =
            super::ExitSummary::process(None, Some(5), None, std::time::Duration::from_millis(10));
        assert!(exit.text.starts_with("signal 5 (SIGTRAP)"), "{}", exit.text);
    }

    /// The replayed messages come from the harness, so its work dir's line
    /// maps win over the finding's when the two differ (a harness rebuilt in
    /// another tree); the finding's are the fallback.
    #[test]
    fn ada_line_maps_prefer_the_harness_work_dir() {
        let root = tempfile::tempdir().unwrap();
        let sidecar = |work: &std::path::Path, original: u32| {
            let dir = work.join("src_instrumented");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("widgets.adb.bhf-lines.json"),
                format!(
                    r#"{{"source_path": "/src/widgets.adb", "anchors": [[1, 1], [30, {original}]]}}"#
                ),
            )
            .unwrap();
        };
        let finding_work = root.path().join("old/work");
        let finding = finding_work.join("results/findings/F-0000-x");
        std::fs::create_dir_all(&finding).unwrap();
        sidecar(&finding_work, 23);
        let harness_work = root.path().join("new/work");
        let harness = harness_work.join("build/H-A0001-x/obj/main");
        std::fs::create_dir_all(harness.parent().unwrap()).unwrap();
        sidecar(&harness_work, 22);
        let remap = |maps: &corpus::SourceLineMaps| {
            maps.remap_message("widgets.adb:30 index check failed").0
        };

        let maps = super::ada_line_maps(&finding, &harness);
        assert_eq!(remap(&maps), "widgets.adb:22 index check failed");

        // A harness outside any work dir: the finding's maps are used.
        let loose = root.path().join("loose/main");
        let maps = super::ada_line_maps(&finding, &loose);
        assert_eq!(remap(&maps), "widgets.adb:23 index check failed");

        // A harness work dir without maps falls back to the finding's too.
        std::fs::remove_dir_all(harness_work.join("src_instrumented")).unwrap();
        let maps = super::ada_line_maps(&finding, &harness);
        assert_eq!(remap(&maps), "widgets.adb:23 index check failed");
    }

    #[test]
    fn harness_roots_start_at_the_work_dir_for_results_layout() {
        let roots = super::harness_work_roots(std::path::Path::new("/w/results/findings/F-1"));
        assert_eq!(roots[0], std::path::PathBuf::from("/w"));
    }

    #[test]
    fn replay_reports_ubsan_stacks_and_check_names_like_the_fuzz_child() {
        let env = crate::fuzz::sanitizer_child_env(false);
        let options = &env.iter().find(|(k, _)| k == "UBSAN_OPTIONS").unwrap().1;
        assert!(options.contains("print_stacktrace=1"), "{options}");
        assert!(options.contains("report_error_type=1"), "{options}");
    }

    #[test]
    fn harness_roots_handle_legacy_depth() {
        let roots = super::harness_work_roots(std::path::Path::new("/w/findings/F-1"));
        assert_eq!(roots[0], std::path::PathBuf::from("/w"));
    }

    /// A finding in a work dir is looked up in that work dir only, never in
    /// `results/` or `results/findings/` as if they were work dirs; a finding
    /// outside one falls back to its grandparent and parent.
    #[test]
    fn harness_roots_are_the_work_dir_when_there_is_one() {
        use std::path::{Path, PathBuf};
        for finding in ["/w/findings/F-1", "/w/results/findings/F-1"] {
            assert_eq!(
                super::harness_work_roots(Path::new(finding)),
                vec![PathBuf::from("/w")],
                "{finding}"
            );
        }
        assert_eq!(
            super::harness_work_roots(Path::new("/x/flat/F-1")),
            vec![PathBuf::from("/x"), PathBuf::from("/x/flat")]
        );
    }

    /// The "no harness" error names each directory it searched once, with
    /// the binary names it looked for, and stays short.
    #[test]
    fn the_no_harness_error_lists_each_searched_dir_once() {
        let work = tempfile::tempdir().unwrap();
        let finding = work.path().join("results/findings/F-0001-aaaaaaaa");
        std::fs::create_dir_all(&finding).unwrap();
        std::fs::write(finding.join("finding.json"), r#"{"harness_id":"H-1"}"#).unwrap();
        let error = super::recorded_harness(&finding).unwrap_err();
        assert!(error.len() < 600, "{} chars: {error}", error.len());
        assert!(
            error.contains("for main, main_afl, main.exe or main_afl.exe"),
            "{error}"
        );
        let build = work.path().join("build").join("H-1").display().to_string();
        assert_eq!(error.matches(&build).count(), 1, "{error}");
        assert!(!error.contains("results/harnesses"), "{error}");
        assert!(!error.contains("findings/harnesses"), "{error}");
        assert!(error.contains("--harness"), "{error}");
    }

    /// A caller without `--harness` (`bhf report --backfill`) gives its own
    /// advice in the "no harness" error.
    #[test]
    fn the_no_harness_error_takes_the_callers_hint() {
        let work = tempfile::tempdir().unwrap();
        let finding = work.path().join("results/findings/F-0001-aaaaaaaa");
        std::fs::create_dir_all(&finding).unwrap();
        std::fs::write(finding.join("finding.json"), r#"{"harness_id":"H-1"}"#).unwrap();
        let error = super::recorded_harness_or(&finding, "HINT").unwrap_err();
        assert!(error.ends_with("HINT"), "{error}");
        assert!(!error.contains("--harness"), "{error}");
        std::fs::remove_file(finding.join("finding.json")).unwrap();
        let error = super::recorded_harness_or(&finding, "HINT").unwrap_err();
        assert!(error.ends_with("HINT"), "{error}");
        assert!(!error.contains("--harness"), "{error}");
    }

    /// A harness whose metadata names no target function: the debugger
    /// breaks at the finding's recorded sink, by its bare name.
    #[test]
    fn the_debugger_breaks_at_the_recorded_sink_without_a_target_function() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("generation-metadata.json"),
            r#"{"schema_version":1,"language":"cpp"}"#,
        )
        .unwrap();
        let raw = serde_json::json!({
            "rule_id": "BHF-201",
            "exception": {"name": "ASAN_HEAP_BUFFER_OVERFLOW", "stack": [
                {"function": "Widget::copy_at(char const*, unsigned long)", "file": "/src/widget/widget.cc", "line": 12},
                {"function": "parse_record(char const*)", "file": "/src/widget/parse.cc", "line": 40},
            ]},
        });
        let dirs = vec![dir.path().to_path_buf()];
        let (function, from) = super::debugger_breakpoint(&dirs, &raw).expect("a breakpoint");
        assert_eq!(function, "Widget::copy_at");
        assert_eq!(from, super::Breakpoint::RecordedSink);
        let args = crate::replay_debugger::command_args(
            crate::replay_debugger::DebuggerKind::Gdb,
            std::path::Path::new("/w/main"),
            std::path::Path::new("/w/testcase.bin"),
            false,
            Some(&function),
            &[],
        );
        assert!(
            args.iter().any(|arg| arg == "break Widget::copy_at"),
            "{args:?}"
        );
        // The metadata's target function wins.
        std::fs::write(
            dir.path().join("generation-metadata.json"),
            r#"{"schema_version":1,"language":"cpp","target_function":"parse_record"}"#,
        )
        .unwrap();
        assert_eq!(
            super::debugger_breakpoint(&dirs, &raw),
            Some(("parse_record".to_owned(), super::Breakpoint::TargetFunction))
        );
        assert_eq!(
            super::debugger_breakpoint(&[], &serde_json::json!({})),
            None
        );
    }

    /// A passthrough harness is recognised by its metadata or its driver
    /// source.
    #[test]
    fn a_passthrough_harness_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = vec![dir.path().to_path_buf()];
        assert!(!super::is_passthrough_harness(&dirs));
        std::fs::write(
            dir.path().join("main.cpp"),
            "/* bhf driver for a passthrough libFuzzer entrypoint. */\n",
        )
        .unwrap();
        assert!(super::is_passthrough_harness(&dirs));
        std::fs::remove_file(dir.path().join("main.cpp")).unwrap();
        std::fs::write(
            dir.path().join("generation-metadata.json"),
            r#"{"target_function":"LLVMFuzzerTestOneInput"}"#,
        )
        .unwrap();
        assert!(super::is_passthrough_harness(&dirs));
    }

    /// The note on an unverified location names its cause.
    #[test]
    fn the_unverified_location_note_names_its_cause() {
        let asan = corpus::parse_sanitizer_report(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x1 bp 0x2 sp 0x3\n\
             WRITE of size 1 at 0x1 thread T0\n\
             \x20   #0 0x4f5a2b  (/w/harnesses/H-1/main+0x4f5a2b)\n",
        )
        .unwrap();
        let fatal = corpus::SanitizerReport {
            kind: "fatal-signal".to_owned(),
            rule_id: "BHF-210",
            message: "harness crashed with SIGSEGV and no sanitizer report".to_owned(),
            check: Some("SIGSEGV".to_owned()),
            ..Default::default()
        };
        let none: [(&str, Option<String>); 0] = [];
        assert_eq!(
            super::unlocated_report_note(&fatal, false, &none),
            "the replay crashed with SIGSEGV and printed no sanitizer report, so where it \
             crashed was not compared"
        );
        assert_eq!(
            super::unlocated_report_note(&asan, true, &none),
            "the harness binary is stripped; replay a build with symbols"
        );
        let child_options = [
            ("ASAN_OPTIONS", Some("verbosity=0:symbolize=0".to_owned())),
            ("UBSAN_OPTIONS", None),
        ];
        let note = super::unlocated_report_note(&asan, false, &child_options);
        assert!(
            note.contains("ASAN_OPTIONS as the harness received it sets symbolize=0"),
            "{note}"
        );
        let turned_back_on = [("ASAN_OPTIONS", Some("symbolize=0:symbolize=1".to_owned()))];
        assert_eq!(
            super::unlocated_report_note(&asan, false, &turned_back_on),
            super::UNSYMBOLIZED_NOTE
        );
        assert_eq!(
            super::unlocated_report_note(&asan, false, &none),
            super::UNSYMBOLIZED_NOTE
        );
    }

    /// The symbolize note reads the options the harness was given, not the
    /// ones bhf inherited: bhf's own `symbolize=1` comes last.
    #[test]
    fn the_symbolize_note_reads_the_options_the_harness_received() {
        let unsymbolized = corpus::parse_sanitizer_report(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x1 bp 0x2 sp 0x3\n\
             WRITE of size 1 at 0x1 thread T0\n\
             \x20   #0 0x4f5a2b  (/w/harnesses/H-1/main+0x4f5a2b)\n",
        )
        .unwrap();
        let recorded = serde_json::json!({
            "rule_id": "BHF-201",
            "exception": {"name": "ASAN_HEAP_BUFFER_OVERFLOW", "stack": [
                {"function": "Widget::copy_at(char const*)", "file": "/src/widget/widget.cc", "line": 12},
            ]},
        });
        let comparison = crate::crash_identity::compare(&recorded, &unsymbolized);
        assert_eq!(comparison.not_compared_fields(), "sink");
        let dir = tempfile::tempdir().unwrap();
        let harness = dir.path().join("main");
        std::fs::write(&harness, "#!/bin/sh\n").unwrap();
        let env = |value: &str| vec![("ASAN_OPTIONS".to_owned(), value.to_owned())];

        let notes = super::unverified_notes(
            &comparison,
            &unsymbolized,
            &harness,
            &env("verbosity=0:symbolize=0:abort_on_error=1:halt_on_error=1:symbolize=1"),
        );
        assert!(
            notes.iter().any(|note| note == super::UNSYMBOLIZED_NOTE),
            "{notes:?}"
        );
        assert!(
            !notes.iter().any(|note| note.contains("sets symbolize=0")),
            "{notes:?}"
        );

        let notes =
            super::unverified_notes(&comparison, &unsymbolized, &harness, &env("symbolize=0"));
        assert!(
            notes
                .iter()
                .any(|note| note
                    .contains("ASAN_OPTIONS as the harness received it sets symbolize=0")),
            "{notes:?}"
        );
    }

    /// Replaying against a harness built with an older input format says so,
    /// read from the metadata beside the harness binary.
    #[test]
    fn replay_notes_a_harness_of_another_input_format() {
        let dir = tempfile::tempdir().unwrap();
        let harness = dir.path().join("main");
        std::fs::write(&harness, b"").unwrap();
        assert!(super::harness_format_note(&harness).is_none());
        std::fs::write(
            dir.path().join("generation-metadata.json"),
            r#"{"schema_version":1,"language":"cpp"}"#,
        )
        .unwrap();
        let note = super::harness_format_note(&harness).expect("format 1 is reported");
        assert!(note.contains("input format 1"), "{note}");
        std::fs::write(
            dir.path().join("generation-metadata.json"),
            format!(
                r#"{{"schema_version":1,"harness_format_version":{}}}"#,
                harness_gen::HARNESS_FORMAT_VERSION
            ),
        )
        .unwrap();
        assert!(super::harness_format_note(&harness).is_none());
    }

    /// A binary `bhf build` staged alone into `build/<id>/` has no metadata
    /// beside it; the note is read from the harness dir whose driver source
    /// the protocol detector found.
    #[test]
    fn replay_notes_the_input_format_of_a_staged_harness() {
        let work = tempfile::tempdir().unwrap();
        let source_dir = work.path().join("harnesses/H-X1");
        let staged_dir = work.path().join("build/H-X1");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::create_dir_all(&staged_dir).unwrap();
        std::fs::write(source_dir.join("main.cpp"), "/* BHF_FRAMED */\n").unwrap();
        std::fs::write(
            source_dir.join("generation-metadata.json"),
            r#"{"schema_version":1,"language":"cpp"}"#,
        )
        .unwrap();
        let harness = staged_dir.join("main");
        std::fs::write(&harness, b"").unwrap();
        let detection = crate::protocol_detect::detect(&harness, &[work.path()]);
        let note = super::harness_format_note_for(&harness, &detection)
            .expect("the source dir's format 1 is reported");
        assert!(note.contains("input format 1"), "{note}");
        // The harness dir is shown as a host path.
        assert!(
            note.contains(
                &std::path::Path::new("harnesses")
                    .join("H-X1")
                    .display()
                    .to_string()
            ),
            "{note}"
        );

        // Metadata beside the binary wins over the source dir's.
        std::fs::write(
            staged_dir.join("generation-metadata.json"),
            format!(
                r#"{{"schema_version":1,"harness_format_version":{}}}"#,
                harness_gen::HARNESS_FORMAT_VERSION
            ),
        )
        .unwrap();
        assert!(super::harness_format_note_for(&harness, &detection).is_none());
    }
}
