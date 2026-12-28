// SPDX-License-Identifier: Apache-2.0

use clap::{Parser, Subcommand};
use config::Profile;
use license_policy::enforce;

/// Source identity supplied by the release builder (or local Git checkout).
pub const BUILD_COMMIT: &str = env!("BHF_GIT_COMMIT");

/// Terminal output, routed so it cannot be eaten by the live progress block.
///
/// `auto` pins a status block to the bottom of the terminal and erases it by
/// walking the cursor up a known number of rows. A bare `eprintln!` issued from
/// anywhere else — a fuzz-engine warning, a build diagnostic — writes into that
/// region without the block knowing, so the next erase walks up the wrong number
/// of rows: the message is wiped and a fragment of the old block is stranded in
/// the scrollback. That was observed in a real sweep, not theorised.
///
/// These forward to the run's console when one is live (which erases, prints and
/// repaints as one unit) and to `eprintln!`/`eprint!` otherwise, so every path —
/// other subcommands, unit tests, anything before the console exists — behaves
/// exactly as it did.
#[macro_export]
macro_rules! bhfeprintln {
    () => { $crate::auto::dashboard::emit_line("") };
    ($($arg:tt)*) => { $crate::auto::dashboard::emit_line(&format!($($arg)*)) };
}

/// [`bhfeprintln`] without the trailing newline, for pre-rendered blocks that
/// carry their own.
#[macro_export]
macro_rules! bhfeprint {
    ($($arg:tt)*) => { $crate::auto::dashboard::emit(&format!($($arg)*)) };
}

/// How bhf prints: the macros below, which have the names of the standard library's and
/// come before them in every module of this crate. Those panic when nobody reads what
/// is printed any more, as after Ctrl-C in `bhf fuzz … | tee log`, which ends `tee`
/// too, or in a terminal that was closed. bhf has what it found to save then.
#[cfg_attr(test, allow(dead_code))]
mod printing {
    use std::fmt::Arguments;
    use std::io::{stderr, stdout, ErrorKind, Result, Write};
    use std::sync::OnceLock;

    /// Why something that was for stdout did not get there. That its reader is gone is
    /// no reason: `head` has seen enough.
    static LOST: OnceLock<String> = OnceLock::new();

    fn note_loss(written: Result<()>) {
        if let Some(error) = written
            .err()
            .filter(|error| error.kind() != ErrorKind::BrokenPipe)
        {
            let _ = LOST.set(error.to_string());
        }
    }

    /// Each in one piece, so that what several processes print is not mixed up.
    pub(crate) fn out(text: Arguments<'_>, end: &str) {
        note_loss(stdout().write_all(format!("{text}{end}").as_bytes()));
    }

    pub(crate) fn err(text: Arguments<'_>, end: &str) {
        let _ = stderr().write_all(format!("{text}{end}").as_bytes());
    }

    /// What bhf exits with, for the `code` it has: a report that is cut short, as on a
    /// full disk, is no success.
    pub(crate) fn exit_code(code: i32) -> i32 {
        note_loss(stdout().flush());
        match (LOST.get(), code) {
            (Some(error), 0) => {
                err(format_args!("bhf: not all output was written: {error}"), "\n");
                1
            }
            (_, code) => code,
        }
    }
}

#[cfg(not(test))]
macro_rules! println {
    () => { $crate::printing::out(format_args!(""), "\n") };
    ($($arg:tt)*) => { $crate::printing::out(format_args!($($arg)*), "\n") };
}

#[cfg(not(test))]
macro_rules! print {
    ($($arg:tt)*) => { $crate::printing::out(format_args!($($arg)*), "") };
}

#[cfg(not(test))]
macro_rules! eprintln {
    () => { $crate::printing::err(format_args!(""), "\n") };
    ($($arg:tt)*) => { $crate::printing::err(format_args!($($arg)*), "\n") };
}

#[cfg(not(test))]
macro_rules! eprint {
    ($($arg:tt)*) => { $crate::printing::err(format_args!($($arg)*), "") };
}

mod ada_bridge;
mod audit;
pub mod auto;
mod benchmark;
mod binary_adapter;
mod binary_fuzz;
mod binary_rehost;
mod binary_scan;
pub mod board_profile;
mod build;
mod capsule;
mod cartography;
pub mod ci;
pub(crate) mod ci_regression;
mod clean;
mod cmplog_cli;
mod collector_run;
mod command_output;
mod corpus;
mod coverage_kind;
mod crash_identity;
mod dashboard;
mod decode_args;
mod differential;
mod env_capsule;
mod explain;
mod export_bundle;
pub mod export_regression;
pub(crate) mod export_regression_ada;
mod extension;
mod extract_state_machines;
mod fake_corba;
mod fatal_signal;
mod finding_arg;
mod fresh_rerun;
mod fuzz;
mod fuzz_lineage;
mod gate_evidence;
mod generate_harness;
mod git_diff;
mod instrument;
mod introspect;
mod kernel;
mod kernel_guest;
pub(crate) mod launch_spec;
mod leak_check;
mod license_audit;
pub mod list_fakes;
pub mod list_oracles;
mod list_targets;
#[cfg(feature = "llm")]
mod llm;
mod llvm_tools;
mod minimize;
mod model;
mod msvc_cc;
mod object_cache;
mod offline_symbolize;
mod ossfuzz_import;
mod pack;
mod policy;
mod probe_backend;
mod project;
mod protocol_detect;
mod readiness;
mod relational;
mod replay;
mod replay_debugger;
mod replay_oracle;
mod report;
mod report_backfill;
mod repro_lane;
mod resource_limits;
mod rules;
mod runner;
mod runners;
mod runtime_assets;
mod runtime_oracles;
mod sbom;
mod scan;
mod serial_port;
mod session_fuzz;
mod session_server;
mod sloc;
mod snippet;
mod source_text;
mod static_scan;
mod stub;
mod support_report;
mod symcc;
mod target_filter;
mod terminal_text;
/// Self-cleaning scratch directories for the tests (the integration tests
/// include the file by path).
#[cfg(test)]
mod test_support;
mod toolchain;
pub mod transport_fault;
mod transport_fuzz;
mod transport_replay;
mod windows_env;
pub mod workdir;

/// The help heading of the options every command takes, which print after
/// the command's own.
const GLOBAL_OPTIONS: &str = "Global Options";

#[derive(Debug, Parser)]
#[command(name = "bhf")]
#[command(version = env!("BHF_VERSION_FULL"))]
#[command(long_version = concat!(env!("BHF_VERSION_FULL"), "\ncommit: ", env!("BHF_GIT_COMMIT")))]
#[command(about = "Discover targets, build harnesses, and fuzz your source tree offline")]
#[command(long_about = "\
Discover targets, build harnesses, and fuzz your source tree offline. \
No model or API key is required.

START HERE:
  bhf auto /path/to/source --work-dir /path/to/bhf_work \\
    --jobs 1 --max-targets 1 --per-target-time 10

Keep the work directory outside the source tree. Install the compiler or \
interpreter for the languages you fuzz: C and C++ need clang and make, and on \
Windows also Visual Studio C++ Build Tools and the Windows SDK.

When the run ends, read /path/to/bhf_work/results/INDEX.md for the findings \
and /path/to/bhf_work/auto/summary.txt for the targets that built, fuzzed or \
were skipped. `bhf auto --help` covers language selection, time budgets and \
build options. If bhf itself fails, run again with `--debug`, then run \
`bhf bug-report <work-dir> --preview`.

COMMANDS BY AREA (run `bhf <command> --help` for details):
  Pipeline      auto, snippet, scan, list, generate-harness,
                build, fuzz, report, model
  Ada build     stub, instrument, fake-corba
  Crash triage  corpus, minimize, replay, capsule,
                verify-poc, env-capsule, differential,
                relational, cmplog, explain, cartography,
                decode-args
  Binaries      binary (scan, adapter, fuzz, rehost: no
                source needed)
  Kernel        kernel (syzlang, import: Linux drivers and
                syzkaller; run, fuzz, replay: a kernel in a
                qemu-system guest)
  Projects      project (validate, list, run,
                import-ossfuzz), extension (validate,
                evaluate, session, minimize)
  Supply chain  sbom, license-audit, static-scan, sloc,
                extract-state-machines
  Reference     rules, list oracles
  Governance    policy, audit, pack, export
  Ops and CI    ci, runners, clean, introspect, bug-report

To find a command by keyword, search this help:
  bhf --help | grep -i sarif")]
struct Args {
    /// License profile: the external tools bhf may run as subprocesses and the
    /// `--probe` capabilities a run may ask for
    ///
    /// `strict-permissive` allows no probe and none of the gated tools;
    /// `external-tools` allows the `gnat_actions` probe, the rizin, Ghidra and
    /// angr adapters, the `--external-tools` analyzers, SymCC (`auto --symcc`)
    /// and bhf's QEMU plugin (`reset=fast`); `research-lab` allows every tool
    /// and probe. bhf links only Apache-2.0/MIT/BSD code, and runs GNAT,
    /// GPRbuild and AFL++, under every profile. Without this option the
    /// `--probe` checks and `binary adapter` use `strict-permissive`, and
    /// `auto --symcc`, the `--external-tools` analyzers and `reset=fast` use
    /// `BHF_PROFILE`, else `external-tools`, which asking for them opts into.
    #[arg(long, value_parser = parse_profile, global = true, help_heading = GLOBAL_OPTIONS)]
    profile: Option<Profile>,

    /// Capability probe the run needs (`gnat_actions`, `libadalang`,
    /// `gnatfuzz`, `gnatcoverage`, `polyorb`). bhf exits 2 when the active
    /// `--profile` does not allow it. Repeatable.
    #[arg(long = "probe", value_name = "PROBE")]
    probes: Vec<String>,

    /// Debug mode: capture a backtrace when bhf itself panics (sets
    /// RUST_BACKTRACE), keep going past a file that crashes bhf, and add
    /// detail to the bug-report.json it writes. Use it when bhf fails on your
    /// tree, so the report holds what is needed to fix the bug.
    #[arg(long, global = true, help_heading = GLOBAL_OPTIONS)]
    debug: bool,

    /// Windows: do not discover Visual Studio. By default, when `INCLUDE`/`LIB`
    /// are not already set (no Developer shell), bhf finds the newest Visual
    /// Studio or Build Tools instance with the C++ toolset (vswhere), applies
    /// the environment its VsDevCmd sets (cached per instance), and uses the
    /// standalone or Visual Studio-bundled clang when none is on PATH. Also
    /// `BHF_NO_VS_ENV=1`.
    #[arg(
        long = "no-vs-env",
        global = true,
        hide = !cfg!(windows),
        help_heading = GLOBAL_OPTIONS
    )]
    no_vs_env: bool,

    /// Windows: target architecture of the discovered Visual Studio
    /// environment (`x64`, `x86`, `arm64`). Default: this machine's.
    #[arg(
        long = "vs-arch",
        global = true,
        value_name = "ARCH",
        hide = !cfg!(windows),
        help_heading = GLOBAL_OPTIONS
    )]
    vs_arch: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

// Variants are ordered by area (clap lists subcommands in declaration order)
// and each carries a keyword-dense one-line description. The first doc-comment
// line becomes the `about` shown in the command list and is intentionally
// written so `bhf --help | grep -i <keyword>` surfaces the right command
// (engine names, formats, standards, and synonyms appear inline).
// `AutoArgs` is by far the largest variant (the flagship command carries many
// sweep/budget/build flags). The enum is parsed exactly once at startup and
// never stored in bulk, so its size is irrelevant — and clap's `Subcommand`
// derive can't take a `Box<Args>`, so boxing isn't an option here anyway.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Command {
    // ── Pipeline: the source -> findings flow ───────────────────────────────
    /// Discover targets, generate harnesses, recover builds, fuzz, and write reports
    #[command(long_about = auto::cli::FIRST_RUN_HELP)]
    Auto(auto::cli::AutoArgs),
    /// Fuzz one pasted function with no project or build: bhf wraps it in a project and runs auto
    ///
    /// bhf detects the function's language from the file's extension or its
    /// content (or takes `--language`), writes a one-file project around it,
    /// and runs `bhf auto` on that project.
    Snippet(snippet::SnippetArgs),
    /// Index an Ada, C or C++ tree into scan_index.json: units, targets, exception handlers
    Scan(scan::ScanArgs),
    /// List a tree's fuzzable targets (`list targets`) or bhf's bug oracles (`list oracles`)
    List(ListArgs),
    /// Generate an Ada, C or C++ fuzzing harness for one function, with the build context it needs
    ///
    /// A generated C/C++ harness prints each decoded argument to stderr when it
    /// runs with BHF_TRACE_ARGS=1. Set BHF_BUFFER_LEN_DIMENSION=1 while
    /// generating to give a byte buffer that has no length parameter its own
    /// length, read from the input. It is off by default: a buffer shorter than
    /// the input can make a function with an implicit length contract overflow
    /// it. The harness records the setting only when it has such a buffer.
    GenerateHarness(generate_harness::GenerateHarnessArgs),
    /// Compile a generated harness (clang or gcc for C/C++, GPRbuild for Ada), natively or cross
    Build(build::BuildArgs),
    /// Fuzz a built harness: bhf's coverage-guided engine, AFL++, libFuzzer, honggfuzz, WinAFL or LibAFL
    Fuzz(fuzz::FuzzArgs),
    /// Write the findings report as Markdown, SARIF 2.1.0, JUnit XML and CSV, crashes deduplicated
    Report(report::ReportArgs),
    /// Train a confidence model from labeled findings, for `bhf report --model`
    Model(model::ModelArgs),

    // ── Build support: unblock a harness that won't compile ─────────────────
    /// Generate Ada stubs for what a harness build reports missing, rebuilding until it compiles
    ///
    /// The stubs cover the types and subprograms the GNAT build reports as
    /// missing. bhf reads `<work-dir>/src_instrumented/` and the harness's
    /// `main.adb`, and writes the stubs and their `manifest.json` to
    /// `<work-dir>/generated_stubs/`. Exit 0 when the harness builds; 4 when
    /// the build stops making progress or reaches its round limit; 5 when a
    /// compiler message cannot be parsed; 2 when the compiler cannot be found
    /// or run; 3 when the work directory is not laid out that way; 1 on
    /// another error.
    Stub(stub::StubArgs),
    /// Add runtrace probe points to an Ada source file, with a breadcrumbs.json that lists them
    Instrument(instrument::InstrumentArgs),
    /// Generate fake CORBA Helper/Skel/Stub Ada packages from IDL or ROS interfaces
    FakeCorba(fake_corba::FakeCorbaArgs),

    // ── Crash triage: corpora, reduction, reproduction ──────────────────────
    /// Import, export, merge and minimize corpora in AFL++, libFuzzer, honggfuzz and bhf layouts
    Corpus(corpus::CorpusArgs),
    /// Shrink a finding's crashing input while it still triggers the same crash
    ///
    /// `--strategy` picks how: `bytes` delta-debugs the input's bytes, `typed`
    /// reduces each decoded argument's value, and `grammar` reduces a grammar
    /// finding on its derivation tree.
    Minimize(minimize::MinimizeArgs),
    /// Re-run a finding's input through its harness (natively, sandboxed or under qemu-user)
    ///
    /// Prints a crash summary, then the verdict. MATCH (exit 0): the replay
    /// crashed with the same rule, kind, signal and sink (or reported site).
    /// MISMATCH (exit 3): it did not crash, or crashed differently. UNVERIFIED
    /// (exit 4): it crashed, but where it crashed could not be compared. Exit 1
    /// on an error.
    Replay(replay::ReplayArgs),
    /// Package a finding's crash as a PoC capsule that rebuilds offline and checks itself
    ///
    /// A capsule holds the input, the harness, its sources, the recorded build,
    /// stubs and vendored dependencies, for a harness in any language bhf
    /// generates. bhf rebuilds each capsule when it packages it: the minimized
    /// input ships only when the rebuilt PoC shows the finding's crash. A
    /// capsule is portable when no file or manifest field in it names the work
    /// directory or the scanned tree; otherwise the summary says
    /// `⚠ not portable: <file> names <path>`. A harness that cannot rebuild
    /// offline is refused with the reason.
    Capsule(capsule::CapsuleArgs),
    /// Rebuild a PoC capsule offline and check that its recorded crash reproduces
    ///
    /// A C or C++ capsule's crash is compared with the finding's field by field,
    /// as `bhf replay` compares it (rule, kind, then sink or site): another crash
    /// of the same sanitizer class is a MISMATCH that names the field that
    /// differs. A capsule packaged before it recorded the finding's identity is
    /// compared by sanitizer class, and the result says so.
    ///
    /// It needs the programs the capsule's manifest lists under `requires` (the
    /// lane's compiler or interpreter, each overridable by its variable, such as
    /// `CC`, `GPRBUILD`, `PYTHON` or `DOTNET`) and a shell, and names any that
    /// are missing. On Windows a C or C++ capsule rebuilds with its `build.ps1`,
    /// which needs no POSIX shell, using the compiler the harness was built with
    /// (cl, clang-cl or clang; `CC`/`CXX` names another), as `requires_windows`
    /// lists it.
    VerifyPoc(capsule::VerifyPocArgs),
    /// Capture the faked environment a native harness's crash depends on, so it replays exactly
    ///
    /// bhf fuzzes some targets by faking the external resources they read and
    /// serving fuzzed bytes on each read. A crash found that way depends on
    /// those bytes, so its input alone may not reproduce it. `env-capsule`
    /// replays the crash under bhf's runtrace shim, records what the shim
    /// served each resource (`env-world.jsonl`), and bundles the record with the
    /// harness binary, the shim, the input and a `replay.sh` that serves the
    /// same bytes again. Each capsule is checked to reproduce before it is
    /// written. Works for a built native harness: C, C++, Ada, Rust, COBOL or
    /// Fortran. A harness that runs in a language runtime (Python, Java) or is
    /// statically linked (Go) is refused with the reason.
    EnvCapsule(env_capsule::EnvCapsuleArgs),
    /// Report inputs on which two harnesses, or a harness and a transformed input, differ (BHF-301)
    Differential(differential::DifferentialArgs),
    /// Fuzz a target under several role/session profiles; report broken relations (BHF-308 to 311)
    ///
    /// Each input runs under every launch profile a policy file declares
    /// (differing in runner, arguments, environment, allowlist and secrets),
    /// and bhf reports a finding when a relation the policy declares between
    /// their results breaks: an unexpected difference or an unexpected match.
    Relational(relational::RelationalArgs),
    /// Recover comparison operands (cmplog / RedQueen) from a runtrace log into a fuzzing dictionary
    Cmplog(cmplog_cli::CmplogArgs),
    /// Explain why a crash fired, from its evidence: input, comparisons, environment, reachability
    Explain(explain::ExplainArgs),
    /// Map which input bytes of a C/C++ crash control the sink's offset, size, index or address
    ///
    /// bhf replays the crash with each input byte flipped and reads how the
    /// sanitizer report changes: the offset, size or index of the bad access,
    /// or a SEGV's faulting address. It writes `<finding>/byte-control.json`
    /// with the exploit primitive that implies, and adds it to the finding.
    Cartography(cartography::CartographyArgs),
    /// Show the value each parameter of a C/C++ harness receives from a testcase or a finding's input
    ///
    /// Runs the harness with its argument trace on when it can run; otherwise
    /// decodes the testcase from the harness's `arg-layout.json` and names
    /// what it cannot decode.
    DecodeArgs(decode_args::DecodeArgsArgs),

    // ── Binaries: no-source / firmware analysis ─────────────────────────────
    /// Analyze binaries and firmware without source: CVE scan, disassembly, fuzzing, rehosting
    Binary(BinaryArgs),

    // ── Kernel drivers: syzkaller ───────────────────────────────────────────
    /// Linux kernel drivers: syzlang descriptions, syzkaller crash import, KCOV fuzzing in QEMU
    ///
    /// `syzlang` writes syzkaller descriptions of a driver's ioctl interface
    /// from its source, and `import` turns syzkaller crash reports into
    /// findings. `run`, `fuzz` and `replay` run system-call programs in a
    /// qemu-system guest with KCOV coverage.
    Kernel(kernel::KernelArgs),

    // ── External project/target profiles ────────────────────────────────────
    /// Validate, list and run targets of a bhf.project.v1 manifest, or import an OSS-Fuzz project
    ///
    /// A project manifest describes targets, their launch, seeds and engine,
    /// and lives outside the source tree.
    Project(project::ProjectArgs),

    // ── Out-of-process extensions (bhf.extension.v1) ─────────────────────────
    /// Run an out-of-process extension (bhf.extension.v1): validate, evaluate, session, minimize
    Extension(extension::ExtensionArgs),

    // ── Supply chain & static analysis ──────────────────────────────────────
    /// Generate an SBOM, match it against an offline CVE database, and gate on severity
    ///
    /// Inventories a source tree, a work directory or a component manifest,
    /// plus any binary inventories you give it.
    Sbom(sbom::SbomArgs),
    /// Check the licenses of bhf's own Cargo dependencies against its Apache-2.0/MIT/BSD policy
    ///
    /// Checks the crates a bhf build links, from the Cargo.lock and THIRD_PARTY.md
    /// of a bhf source checkout. To list a scanned tree's dependencies and their
    /// licenses, use `bhf sbom`.
    LicenseAudit(license_audit::LicenseAuditArgs),
    /// Run bhf's static-analysis rules (MISRA, CWE) over source: report, SARIF, baseline diff
    StaticScan(static_scan::StaticScanArgs),
    /// Count source lines per language in one or more trees, without running rules
    ///
    /// It runs the same count as `bhf static-scan --sloc`, without the rule
    /// engine, so it is faster.
    Sloc(sloc::SlocArgs),
    /// Print the state machines of Ada protected and task types as JSON (protocol analysis)
    ExtractStateMachines(extract_state_machines::ExtractStateMachinesArgs),

    // ── Reference data ──────────────────────────────────────────────────────
    /// Browse the rule catalog: BHF-NNNN ids, CWE/CERT/MISRA mappings, severity
    Rules(rules::RulesArgs),

    // ── Governance & air-gapped distribution ────────────────────────────────
    /// Explain, validate or dry-run a policy-as-code file (rules, tools, runners, CI gates, waivers)
    Policy(policy::PolicyArgs),
    /// Append an event to a JSONL audit log, or read and summarize one
    Audit(audit::AuditArgs),
    /// Build, sign, verify and install air-gapped update packs; import OSV and NVD advisories
    Pack(pack::PackArgs),
    /// Write a hashed manifest of a work directory's results for an air-gapped handoff
    ///
    /// The manifest lists each result file with its SHA-256, plus any policy,
    /// update packs, audit log and runner files you add. `--bundle-dir` also
    /// copies them into one directory. `bhf export regression` writes a
    /// standalone regression suite instead.
    Export(export_bundle::ExportArgs),

    // ── Ops, CI & diagnostics ───────────────────────────────────────────────
    /// Run `bhf auto` for CI: Markdown summary to GITHUB_STEP_SUMMARY, gate on severity
    Ci(ci::CiArgs),
    /// Manage runner profiles and job handoffs for distributed runs
    Runners(runners::RunnersArgs),
    /// Compact or remove selected work-directory outputs (build, corpus, reports, findings)
    Clean(clean::CleanArgs),
    /// Compare a tree's targets with a previous auto/run.json: coverage blockers per target
    Introspect(introspect::IntrospectArgs),
    /// Write a short support report from an auto work directory, with source and names scrubbed
    BugReport(support_report::SupportReportArgs),
    /// Ask a language model (the `codex` or `claude` CLI, a hosted API or a
    /// local server) to plan runs, help with harnesses, explain findings and
    /// diagnose failures
    #[cfg(feature = "llm")]
    Llm(llm::LlmArgs),

    // ── Internal / metrics: hidden from the default menu, still runnable ─────
    /// Emit governance dashboard data (audit, policy, runner manifest) as JSON
    #[command(hide = true)]
    Dashboard(dashboard::DashboardArgs),
    /// Score fuzzing-effort readiness against validation/benchmark/pattern claims (maturity scorecard)
    #[command(hide = true)]
    Readiness(readiness::ReadinessArgs),
    /// Measure fuzz performance — seeded metrics or pattern coverage — against a manifest
    #[command(hide = true)]
    Benchmark(benchmark::BenchmarkArgs),

    // ── Deprecated flat aliases (hidden): superseded by `binary`/`list` ──────
    // Kept so existing scripts and IDE integrations keep working.
    /// Deprecated alias for `bhf binary scan`.
    #[command(name = "binary-scan", hide = true)]
    BinaryScan(binary_scan::BinaryScanArgs),
    /// Deprecated alias for `bhf binary adapter`.
    #[command(name = "binary-adapter", hide = true)]
    BinaryAdapter(binary_adapter::BinaryAdapterArgs),
    /// Deprecated alias for `bhf binary fuzz`.
    #[command(name = "binary-fuzz", hide = true)]
    BinaryFuzz(binary_fuzz::BinaryFuzzArgs),
    /// Deprecated alias for `bhf list targets`.
    #[command(name = "list-targets", hide = true)]
    ListTargets(list_targets::ListTargetsArgs),
    /// Deprecated alias for `bhf list oracles`.
    #[command(name = "list-oracles", hide = true)]
    ListOracles(list_oracles::ListOraclesArgs),
}

/// `bhf binary <scan|adapter|fuzz|rehost>` — no-source analysis of compiled
/// artifacts and firmware images. Groups the former `binary-*` top-level
/// commands.
#[derive(Debug, clap::Args)]
struct BinaryArgs {
    #[command(subcommand)]
    command: BinaryCommand,
}

#[derive(Debug, Subcommand)]
// `Fuzz` carries the feature-rich `BinaryFuzzArgs` (runner/target-args, runtime
// oracles, postcondition hooks); boxing it is not an option because clap's derive
// needs the variant to hold the `Args` type directly, not `Box<Args>`.
#[allow(clippy::large_enum_variant)]
enum BinaryCommand {
    /// Inventory binaries and firmware, unpack archives, match components to a CVE database
    Scan(binary_scan::BinaryScanArgs),
    /// List a binary's functions, calls, strings and xrefs with Rizin, Ghidra headless or angr, run as subprocesses
    Adapter(binary_adapter::BinaryAdapterArgs),
    /// Fuzz an executable without source: stdin or file input, blind or AFL++ QEMU/Frida mode
    Fuzz(binary_fuzz::BinaryFuzzArgs),
    /// Fuzz an unmodified Cortex-M firmware image (ELF or raw) in bhf's emulator
    ///
    /// The input reaches the firmware in a fixed buffer, through modelled
    /// peripheral (MMIO) reads, whose address windows can come from an SVD
    /// file, and through interrupts on a schedule the input chooses. bhf
    /// records edge coverage. An invalid memory access, a bad PC or a
    /// HardFault is a finding, labelled `rehosted, peripheral-modelled`.
    Rehost(binary_rehost::BinaryRehostArgs),
}

/// `bhf list <targets|oracles>` — enumerate discovered fuzzable targets or
/// the bug-oracle inventory.
#[derive(Debug, clap::Args)]
struct ListArgs {
    #[command(subcommand)]
    command: ListCommand,
}

#[derive(Debug, Subcommand)]
enum ListCommand {
    /// List the fuzzable functions in a source tree, ranked, as a table or JSON
    Targets(list_targets::ListTargetsArgs),
    /// List bhf's bug oracles: each one's rule, category and the dangerous APIs it watches
    Oracles(list_oracles::ListOraclesArgs),
}

/// The `bhf` executable answers to other names: `bhf-cl` is the MSVC front
/// end of the cl harness lane, and a compiler's name (`cl.exe`, `clang.exe`)
/// inside a Windows build-capture shim directory is that capture shim. And bhf
/// starts itself in a harness's sandbox to run it there.
fn run_multicall(argv: &[std::ffi::OsString]) -> Option<i32> {
    #[cfg(unix)]
    match argv.get(1).and_then(|arg| arg.to_str()) {
        Some(fuzz::sandboxed::SERVE) => return Some(fuzz::sandboxed::serve()),
        Some(fuzz::sandbox_keeper::KEEP) => return Some(fuzz::sandbox_keeper::keep()),
        _ => {}
    }
    let stem = std::path::Path::new(argv.first()?)
        .file_stem()?
        .to_str()?
        .to_ascii_lowercase();
    if stem == msvc_cc::FRONT_END_STEM {
        return Some(msvc_cc::run(&argv[1..]));
    }
    if std::env::var_os(auto::build_probe::SHIM_MAP_ENV).is_some()
        && auto::build_probe::is_intercept_shim_name(&stem)
    {
        return Some(auto::build_probe::run_intercept_shim(&stem, &argv[1..]));
    }
    None
}

/// The narrowest terminal on which every command's short help (`-h`) prints
/// each option's help beside it. On a narrower one there is no room beside
/// the widest options, so short help prints each option's help on the line
/// after it, as long help always does.
const SIDE_BY_SIDE_HELP_WIDTH: usize = 72;

/// The width help wraps to, found as clap finds it: the terminal's, else
/// `COLUMNS` (when the output is not a terminal), else 100.
fn help_width() -> usize {
    terminal_size::terminal_size()
        .map(|(width, _)| usize::from(width.0))
        .or_else(|| std::env::var("COLUMNS").ok()?.parse().ok())
        .filter(|&width| width > 0)
        .unwrap_or(100)
}

/// bhf's command line, with its help laid out for a terminal `width` columns
/// wide.
fn command_for_width(width: usize) -> clap::Command {
    use clap::CommandFactory;
    Args::command()
        .term_width(width)
        .next_line_help(width < SIDE_BY_SIDE_HELP_WIDTH)
}

/// Parse bhf's command line. For `bhf auto`, `bhf ci` and `bhf build`, also
/// record which flags the command line gave, so a config file fills only the
/// others.
fn parse_args(argv: Vec<std::ffi::OsString>) -> Result<Args, clap::Error> {
    use clap::FromArgMatches;
    let mut command = command_for_width(help_width());
    let matches = command.try_get_matches_from_mut(argv)?;
    let mut args = Args::from_arg_matches(&matches).map_err(|error| error.format(&mut command))?;
    match (&mut args.command, matches.subcommand()) {
        (Some(Command::Auto(auto_args)), Some(("auto", sub))) => {
            auto_args.given = auto::cli::given_arg_ids(sub);
        }
        (Some(Command::Ci(ci_args)), Some(("ci", sub))) => {
            ci_args.given = auto::cli::given_arg_ids(sub);
        }
        (Some(Command::Build(build_args)), Some(("build", sub))) => {
            build_args.toolchain_args.given = auto::cli::given_arg_ids(sub);
        }
        _ => {}
    }
    Ok(args)
}

pub fn run_from<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let argv: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    #[cfg(unix)]
    fuzz::sandboxed::remember_bhf(&argv);
    if let Some(code) = run_multicall(&argv) {
        return code;
    }
    let args = match parse_args(argv) {
        Ok(args) => args,
        Err(error) => {
            let _ = error.print();
            return error.exit_code();
        }
    };

    // Install the self-diagnostics panic hook up front so an internal panic in
    // ANY subcommand is captured (with a backtrace under `--debug`) rather than
    // just aborting. The `auto` sweep additionally catches per-target panics and
    // writes a bug-report.
    auto::bug_report::init(args.debug);

    let profile = args.profile.unwrap_or(Profile::StrictPermissive);
    let probe_refs = args.probes.iter().map(String::as_str).collect::<Vec<_>>();
    if let Err(error) = enforce(profile, &probe_refs) {
        eprintln!("{error}");
        return 2;
    }
    // A given `--profile` gates the tools this run asks for ahead of
    // `BHF_PROFILE` until the run returns; the fuzz workers it starts get it
    // on their command line.
    let _given_profile = config::GivenProfile::enter(args.profile);

    #[cfg(windows)]
    if args.command.is_some() {
        let environment = windows_env::activate(&windows_env::ActivationOptions {
            disabled: args.no_vs_env,
            arch: args.vs_arch.clone(),
        });
        if environment.source != "developer_shell" {
            eprintln!("bhf: build environment: {}", environment.summary());
        }
    }
    #[cfg(windows)]
    build::activate_windows_clang_runtime();

    match args.command {
        Some(Command::Auto(auto_args)) => {
            build::activate_compatible_clang();
            // Info and plan modes produce no findings: no producer record and
            // no results/ (`--list-fakes` never touches the work dir at all).
            if auto_args.list_fakes || auto_args.list_targets || auto_args.dry_run {
                auto::cli::run(auto_args)
            } else {
                let work = auto_args.work_dir.clone();
                with_results(&work, "auto", None, workdir::auto_status, || {
                    auto::cli::run(auto_args)
                })
            }
        }
        // Nested parents. The flat BinaryScan/.../ListOracles arms below are
        // retained for the hidden back-compat aliases.
        Some(Command::Binary(binary)) => match binary.command {
            BinaryCommand::Scan(args) => binary_scan::run(args),
            BinaryCommand::Adapter(args) => binary_adapter::run(args, profile),
            BinaryCommand::Fuzz(args) => {
                let work = args.work_dir.clone();
                with_results(
                    &work,
                    "binary fuzz",
                    None,
                    |_| results::model::ProducerStatus::Complete,
                    || binary_fuzz::run(args),
                )
            }
            BinaryCommand::Rehost(args) => {
                let work = args.work_dir.clone();
                with_results(
                    &work,
                    "binary rehost",
                    None,
                    |_| results::model::ProducerStatus::Complete,
                    || binary_rehost::run(args),
                )
            }
        },
        // `bhf project` manages its own isolated work dir, provenance, and
        // results layout (via `project::run`), so it is NOT wrapped in the
        // `with_results` producer bracket.
        Some(Command::Project(project_args)) => project::run(project_args),
        Some(Command::Kernel(kernel_args)) => kernel::run(kernel_args),
        // `bhf extension` manages its own work dir, findings, and run provenance
        // (via `extension::run`), so it is NOT wrapped in the `with_results`
        // producer bracket (mirroring `bhf project`).
        Some(Command::Extension(extension_args)) => extension::run(extension_args),
        // `bhf relational` manages its own work dir, findings, and producer
        // bracket (via `relational::run`), so it is NOT wrapped in the
        // `with_results` bracket here (mirroring `bhf project`/`bhf extension`).
        Some(Command::Relational(relational_args)) => relational::run(relational_args),
        Some(Command::List(list)) => match list.command {
            ListCommand::Targets(args) => match list_targets::run(args) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("{error:#}");
                    1
                }
            },
            ListCommand::Oracles(args) => list_oracles::run(args),
        },
        Some(Command::Audit(args)) => audit::run(args),
        Some(Command::Benchmark(args)) => benchmark::run(args),
        Some(Command::BinaryAdapter(args)) => binary_adapter::run(args, profile),
        Some(Command::BinaryFuzz(args)) => {
            let work = args.work_dir.clone();
            with_results(
                &work,
                "binary fuzz",
                None,
                |_| results::model::ProducerStatus::Complete,
                || binary_fuzz::run(args),
            )
        }
        Some(Command::BinaryScan(args)) => binary_scan::run(args),
        Some(Command::BugReport(args)) => support_report::run(args),
        Some(Command::Build(build_args)) => {
            build::activate_compatible_clang();
            build::run(build_args)
        }
        Some(Command::Capsule(args)) => capsule::run(args),
        Some(Command::VerifyPoc(args)) => capsule::run_verify(args),
        Some(Command::EnvCapsule(args)) => env_capsule::run(args),
        Some(Command::Ci(ci_args)) => {
            let work = ci_args.work_dir.clone();
            with_results(&work, "ci", None, workdir::auto_status, || ci::run(ci_args))
        }
        Some(Command::Clean(clean_args)) => clean::run(clean_args),
        Some(Command::Cmplog(args)) => cmplog_cli::run(args),
        Some(Command::Corpus(corpus_args)) => corpus::run(corpus_args),
        Some(Command::Dashboard(args)) => dashboard::run(args),
        Some(Command::Differential(diff_args)) => {
            let diff_args = diff_args.resolve_deprecated_out();
            let work = diff_args.work_dir.clone();
            with_results(
                &work,
                "differential",
                None,
                |_| results::model::ProducerStatus::Complete,
                || differential::run(diff_args),
            )
        }
        Some(Command::Explain(args)) => explain::run(args),
        Some(Command::DecodeArgs(args)) => decode_args::run(args),
        Some(Command::Cartography(args)) => {
            let work = args.work_dir.clone();
            with_results(
                &work,
                "cartography",
                None,
                |_| results::model::ProducerStatus::Complete,
                || cartography::run(args),
            )
        }
        Some(Command::ExtractStateMachines(args)) => extract_state_machines::run(args),
        Some(Command::FakeCorba(fake_corba_args)) => fake_corba::run(fake_corba_args),
        Some(Command::Export(args)) => export_bundle::run(args),
        Some(Command::Fuzz(fuzz_args)) => {
            let work = fuzz_args.work_dir.clone();
            with_results(
                &work,
                "fuzz",
                None,
                |_| {
                    if replay_min::interrupt::requested() {
                        results::model::ProducerStatus::Partial
                    } else {
                        results::model::ProducerStatus::Complete
                    }
                },
                || fuzz::run(fuzz_args),
            )
        }
        Some(Command::LicenseAudit(license_audit_args)) => {
            license_audit::run(license_audit_args, profile)
        }
        #[cfg(feature = "llm")]
        Some(Command::Llm(args)) => llm::run(args),
        Some(Command::ListOracles(args)) => list_oracles::run(args),
        Some(Command::ListTargets(list_args)) => match list_targets::run(list_args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("{error:#}");
                1
            }
        },
        Some(Command::GenerateHarness(generate_args)) => match generate_harness::run(generate_args)
        {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{error:#}");
                1
            }
        },
        Some(Command::Instrument(instrument_args)) => match instrument::run(instrument_args) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{error:#}");
                1
            }
        },
        Some(Command::Introspect(introspect_args)) => match introspect::run(introspect_args) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("{error:#}");
                1
            }
        },
        Some(Command::Minimize(minimize_args)) => match minimize::work_dir_hint(&minimize_args) {
            Some(work) => with_results(
                &work,
                "minimize",
                None,
                |_| results::model::ProducerStatus::Complete,
                || minimize::run(minimize_args),
            ),
            None => minimize::run(minimize_args),
        },
        Some(Command::Model(model_args)) => model::run(model_args),
        Some(Command::Pack(args)) => pack::run(args),
        Some(Command::Policy(args)) => policy::run(args),
        Some(Command::Readiness(args)) => readiness::run(args),
        Some(Command::Report(report_args))
            if report_args.findings.is_none() && report_args.out.is_none() =>
        {
            // `report` is not a producer: no manifest record. It rebuilds the
            // index directly, and must exit non-zero when the rebuild fails.
            let work = report_args.work_dir.clone();
            if let Err(error) = workdir::prepare(&work) {
                bhfeprintln!("error: {error:#}");
                return 1;
            }
            // Replay findings that lack the evidence a current run records
            // before the index is rebuilt from them, with the toolchain (and
            // so the symbolizer) `bhf auto` gives its fuzz children.
            if report_args.backfill {
                build::activate_compatible_clang();
                report_backfill::run(&work);
                let (captured, uncaptured) = gate_evidence::run_pass(&work);
                bhfeprintln!(
                    "bhf: backfill: comparison evidence recorded for {captured} finding(s); \
                     {uncaptured} left for `bhf explain` (time budget)"
                );
            }
            match results::rebuild(&work, &results::RebuildOptions::default()) {
                Ok(summary) => {
                    bhfeprintln!(
                        "Results: {} ({} findings)",
                        summary.index_path.display(),
                        summary.findings
                    );
                    workdir::warn_about_damaged_inputs(&summary);
                }
                Err(error) => {
                    bhfeprintln!("error: results index not rebuilt: {error}");
                    return 1;
                }
            }
            report::run(report_args)
        }
        Some(Command::Report(report_args)) => report::run(report_args),
        Some(Command::Replay(replay_args)) => {
            // The same toolchain `auto` puts on PATH for its fuzz children, so
            // a replay's sanitizer report is symbolized as theirs was.
            build::activate_compatible_clang();
            replay::run(replay_args)
        }
        Some(Command::Rules(rules_args)) => rules::run(rules_args),
        Some(Command::Runners(args)) => runners::run(args),
        Some(Command::Scan(scan_args)) => scan::run(scan_args),
        Some(Command::Snippet(snippet_args)) => {
            build::activate_compatible_clang();
            let work = snippet_args.work_dir.clone();
            with_results(&work, "snippet", None, workdir::auto_status, || {
                snippet::run(snippet_args)
            })
        }
        Some(Command::Sbom(args)) => {
            let (_, into_results) = args.output_target();
            if into_results {
                let work = args.work_dir.clone();
                let root = args.path.clone();
                // `sbom` also accepts a manifest file; only a dir is a source root.
                with_results(
                    &work,
                    "sbom",
                    root.is_dir().then_some(root.as_path()),
                    |_| results::model::ProducerStatus::Complete,
                    || sbom::run(args),
                )
            } else {
                sbom::run(args)
            }
        }
        Some(Command::StaticScan(args)) => {
            let (_, into_results) = args.output_target();
            if into_results {
                let work = args.work_dir.clone();
                let root = args.path.clone();
                with_results(
                    &work,
                    "static-scan",
                    Some(&root),
                    |_| results::model::ProducerStatus::Complete,
                    || static_scan::run(args),
                )
            } else {
                static_scan::run(args)
            }
        }
        Some(Command::Sloc(args)) => sloc::run(args),
        Some(Command::Stub(stub_args)) => stub::run(stub_args),
        None => 0,
    }
}

/// The process: run the command it was given and end with its exit code, or by
/// the signal that told it to stop, where the command saved what it had first.
/// A child that an orchestrator spawned ends with its exit code then too: it
/// did all it was asked to.
pub fn main() -> ! {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(code) = object_cache::run_as_compiler(&argv) {
        std::process::exit(code);
    }
    object_cache::set_program();
    #[cfg(windows)]
    {
        replay_min::interrupt::end_with_all_that_was_started();
        replay_min::process::die_unreported();
    }
    let code = printing::exit_code(run_from(std::env::args()));
    if !results_are_deferred() {
        replay_min::interrupt::end_if_requested();
    }
    std::process::exit(code)
}

/// Whether an orchestrator spawned this bhf, and records what it did itself.
fn results_are_deferred() -> bool {
    std::env::var_os(::corpus::layout::RESULTS_DEFER_ENV).is_some_and(|v| v == "1")
}

/// Run a findings-producing command inside a results bracket: migrate a legacy
/// work dir, run, then append to results/manifest.json and rebuild results/.
/// `prepare` is idempotent, so commands that also call it themselves are fine.
/// `source_root` is the scanned tree, for commands that know it directly.
fn with_results(
    work_dir: &std::path::Path,
    command: &str,
    source_root: Option<&std::path::Path>,
    status: impl FnOnce(&std::path::Path) -> results::model::ProducerStatus,
    run: impl FnOnce() -> i32,
) -> i32 {
    let defer = results_are_deferred();
    with_results_in(work_dir, command, source_root, defer, status, run)
}

/// [`with_results`] with the [`::corpus::layout::RESULTS_DEFER_ENV`] switch
/// passed in. A deferred run (a child an orchestrator spawned) leaves the
/// producer record and the rebuild to its parent; a run whose work dir does
/// not exist afterwards (a missing or mistyped path) records nothing, so the
/// bracket never creates one.
fn with_results_in(
    work_dir: &std::path::Path,
    command: &str,
    source_root: Option<&std::path::Path>,
    defer: bool,
    status: impl FnOnce(&std::path::Path) -> results::model::ProducerStatus,
    run: impl FnOnce() -> i32,
) -> i32 {
    if let Err(error) = workdir::prepare(work_dir) {
        bhfeprintln!("error: {error:#}");
        return 1;
    }
    let mut producer = results::ProducerRun::begin(work_dir, command, std::env::args().collect());
    if let Some(root) = source_root {
        producer = producer.source_root(&workdir::plain_canonical(root));
    }
    let code = run();
    if defer || !work_dir.is_dir() {
        return code;
    }
    workdir::finish(producer, code, status(work_dir));
    code
}

fn parse_profile(value: &str) -> Result<Profile, String> {
    value.parse::<Profile>().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{run_from, Args};
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static PATH_LOCK: Mutex<()> = Mutex::new(());

    fn complete(_: &Path) -> results::model::ProducerStatus {
        results::model::ProducerStatus::Complete
    }

    #[test]
    fn deferred_bracket_runs_the_command_but_records_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ran = false;
        let code = super::with_results_in(tmp.path(), "fuzz", None, true, complete, || {
            ran = true;
            3
        });
        assert_eq!((code, ran), (3, true));
        assert!(
            !tmp.path().join("results").exists(),
            "no record, no rebuild"
        );

        let code = super::with_results_in(tmp.path(), "fuzz", None, false, complete, || 0);
        assert_eq!(code, 0);
        assert!(tmp.path().join("results/manifest.json").is_file());
    }

    #[test]
    fn bracket_never_creates_a_missing_work_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("typo");
        let code = super::with_results_in(&missing, "fuzz", None, false, complete, || 3);
        assert_eq!(code, 3);
        assert!(!missing.exists());
    }

    #[test]
    fn bracket_records_the_canonical_source_root() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let dotted = src.join("sub/..");
        super::with_results_in(&work, "static-scan", Some(&dotted), false, complete, || 0);
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(work.join("results/manifest.json")).unwrap()).unwrap();
        // Resolved, and without Windows' `\\?\` prefix.
        let root = manifest["source"]["root"].as_str().unwrap();
        assert_eq!(
            Path::new(root),
            super::workdir::plain_canonical(&src).as_path()
        );
        assert!(!root.starts_with(r"\\?\"), "{root}");
    }

    #[test]
    fn every_subcommand_has_a_description() {
        use clap::CommandFactory;
        let cmd = Args::command();
        let missing: Vec<String> = cmd
            .get_subcommands()
            .filter(|c| c.get_name() != "help")
            .filter(|c| c.get_about().is_none())
            .map(|c| c.get_name().to_owned())
            .collect();
        assert!(
            missing.is_empty(),
            "every command needs a `--help` description; missing: {missing:?}"
        );
    }

    #[test]
    fn help_descriptions_are_greppable_by_keyword() {
        use clap::CommandFactory;
        let cmd = Args::command();
        let about_of = |name: &str| -> String {
            cmd.get_subcommands()
                .find(|c| c.get_name() == name)
                .and_then(|c| c.get_about())
                .map(|s| s.to_string().to_lowercase())
                .unwrap_or_default()
        };
        // Users grep the command list by domain keyword; the description must
        // carry the term even when it isn't in the command name.
        for (command, keyword) in [
            ("report", "sarif"),
            ("fuzz", "afl"),
            ("sbom", "cve"),
            ("static-scan", "misra"),
            ("minimize", "crash"),
            ("cmplog", "redqueen"),
            ("replay", "qemu"),
            ("fake-corba", "idl"),
        ] {
            assert!(
                about_of(command).contains(keyword),
                "`{command}` description should be grep-able by '{keyword}', got: {:?}",
                about_of(command)
            );
        }
    }

    #[test]
    fn binary_and_list_nest_with_hidden_backcompat_aliases() {
        use clap::CommandFactory;
        let cmd = Args::command();
        let sub = |name: &str| {
            cmd.get_subcommands()
                .find(|c| c.get_name() == name)
                .cloned()
        };

        let binary = sub("binary").expect("`binary` parent exists");
        let bsubs: Vec<&str> = binary.get_subcommands().map(|c| c.get_name()).collect();
        for expected in ["scan", "adapter", "fuzz", "rehost"] {
            assert!(
                bsubs.contains(&expected),
                "binary missing `{expected}`: {bsubs:?}"
            );
        }
        let list = sub("list").expect("`list` parent exists");
        let lsubs: Vec<&str> = list.get_subcommands().map(|c| c.get_name()).collect();
        for expected in ["targets", "oracles"] {
            assert!(
                lsubs.contains(&expected),
                "list missing `{expected}`: {lsubs:?}"
            );
        }

        // Old flat names still parse, but are hidden from the menu.
        for alias in [
            "binary-scan",
            "binary-adapter",
            "binary-fuzz",
            "list-targets",
            "list-oracles",
        ] {
            let c = sub(alias).unwrap_or_else(|| panic!("back-compat alias `{alias}` missing"));
            assert!(c.is_hide_set(), "`{alias}` should be hidden");
        }

        // Internal/metrics commands are runnable but hidden.
        for dev in ["benchmark", "dashboard", "readiness"] {
            let c = sub(dev).unwrap_or_else(|| panic!("`{dev}` missing"));
            assert!(c.is_hide_set(), "`{dev}` should be hidden");
        }
        // `bhf model` trains the finding classifier a user labels: listed.
        assert!(!sub("model").expect("`model` exists").is_hide_set());
    }

    /// Every command's short (`-h`) and long (`--help`) help, hidden commands
    /// included, as bhf prints it on a terminal `width` columns wide, each
    /// named by the command line that prints it. clap's generated `help`
    /// commands, which take no options, are left out.
    fn every_help(width: usize) -> Vec<(String, String)> {
        fn walk(command: &mut clap::Command, name: String, helps: &mut Vec<(String, String)>) {
            helps.push((format!("{name} -h"), command.render_help().to_string()));
            let long = command.render_long_help().to_string();
            helps.push((format!("{name} --help"), long));
            let subs = command.get_subcommands_mut();
            for sub in subs.filter(|sub| sub.get_name() != "help") {
                let name = format!("{name} {}", sub.get_name());
                walk(sub, name, helps);
            }
        }
        let mut root = super::command_for_width(width);
        root.build();
        let mut helps = Vec::new();
        walk(&mut root, "bhf".to_owned(), &mut helps);
        helps
    }

    /// Help wraps to the terminal width, short and long, on a terminal wide
    /// enough for each option's help beside it and on one too narrow for
    /// that: no line is wider, except what clap cannot wrap: one word that
    /// does not fit, an option's name and value on a line of their own, and
    /// the usage line.
    #[test]
    fn every_help_wraps_to_the_terminal_width() {
        let unwrappable = |line: &str| {
            let text = line.trim_start();
            text.split_whitespace().count() == 1
                || (text.starts_with('-') && !text.contains("  "))
                || line.starts_with("Usage: ")
        };
        for width in [40, 60, 100] {
            let helps = every_help(width);
            assert!(helps.len() > 100, "{}", helps.len());
            for (page, help) in helps {
                for line in help.lines() {
                    assert!(
                        line.chars().count() <= width || unwrappable(line),
                        "`{page}` at {width} columns has a wider line:\n{line}\n\n{help}"
                    );
                }
            }
        }
    }

    /// The help bhf writes out line by line (the top-level guide, `auto`'s
    /// first-run help and recommended sweep) wraps evenly on any terminal:
    /// each paragraph is one line, which clap wraps as a whole, and each
    /// indented line (a command to copy, a table row) fits 60 columns, so it
    /// prints whole there.
    #[test]
    fn the_help_written_line_by_line_wraps_evenly() {
        use clap::CommandFactory;
        fn texts(command: &clap::Command, name: String, out: &mut Vec<(String, String)>) {
            let blocks = [
                command.get_long_about(),
                command.get_before_help(),
                command.get_before_long_help(),
                command.get_after_help(),
                command.get_after_long_help(),
            ];
            for block in blocks.into_iter().flatten() {
                out.push((name.clone(), block.to_string()));
            }
            for sub in command.get_subcommands() {
                texts(sub, format!("{name} {}", sub.get_name()), out);
            }
        }
        let mut blocks = Vec::new();
        texts(&Args::command(), "bhf".to_owned(), &mut blocks);
        let named = |command: &str| blocks.iter().any(|(name, _)| name == command);
        assert!(named("bhf") && named("bhf auto"), "{blocks:?}");
        let prose = |line: &str| !line.is_empty() && !line.starts_with(' ');
        for (command, block) in &blocks {
            let lines = block.lines().collect::<Vec<_>>();
            for pair in lines.windows(2) {
                assert!(
                    !(prose(pair[0]) && prose(pair[1])),
                    "`{command}` help wraps a paragraph by hand:\n{}\n{}",
                    pair[0],
                    pair[1]
                );
            }
            for line in lines.iter().filter(|line| line.starts_with(' ')) {
                assert!(
                    line.chars().count() <= 60,
                    "`{command}` help has an indented line wider than 60 columns:\n{line}"
                );
            }
        }
    }

    /// The global options print after the command's own options and commands,
    /// under their own heading, in every command's help.
    #[test]
    fn the_global_options_follow_each_commands_own() {
        let starts_option = |part: &str, option: &str| {
            part.lines()
                .any(|line| line.split_whitespace().next() == Some(option))
        };
        for (page, help) in every_help(1000) {
            let at = help
                .find("\nGlobal Options:\n")
                .unwrap_or_else(|| panic!("`{page}` has no Global Options:\n{help}"));
            let (own, global) = help.split_at(at);
            for option in ["--profile", "--debug"] {
                assert!(
                    starts_option(global, option) && !starts_option(own, option),
                    "`{page}` lists {option} among its own options:\n{help}"
                );
            }
            assert!(
                !global.contains("\nOptions:\n") && !global.contains("\nCommands:\n"),
                "`{page}` lists its own options after the global ones:\n{help}"
            );
        }
    }

    /// `--profile` is recorded only when the command line gives it, so a gate
    /// with a default of its own tells `--profile strict-permissive` from none.
    #[test]
    fn the_profile_option_is_none_unless_given() {
        let parse = |argv: &[&str]| {
            super::parse_args(argv.iter().map(OsString::from).collect())
                .unwrap()
                .profile
        };
        assert_eq!(parse(&["bhf", "rules", "list"]), None);
        assert_eq!(
            parse(&["bhf", "rules", "--profile", "research-lab", "list"]),
            Some(config::Profile::ResearchLab)
        );
    }

    /// A run's `--profile` ends with the run. A later run in the same
    /// process (bhf-daemon runs each request in process) that gives none
    /// gates `reset=fast` on `BHF_PROFILE`, else on the default, which
    /// allows it.
    #[test]
    fn a_given_profile_ends_with_its_run() {
        use crate::auto::external_tools::qemu_plugin_profile;
        let before = qemu_plugin_profile();
        let code = run_from(["bhf", "--profile", "strict-permissive"]);
        assert_eq!(code, 0);
        assert_eq!(config::Profile::given(), None);
        assert_eq!(qemu_plugin_profile(), before);
    }

    #[test]
    fn strict_permissive_gnat_actions_exits_two() {
        assert_eq!(
            run_from([
                "bhf",
                "--profile",
                "strict-permissive",
                "--probe",
                "gnat_actions"
            ]),
            2
        );
    }

    #[test]
    fn external_tools_gnat_actions_exits_zero() {
        assert_eq!(
            run_from([
                "bhf",
                "--profile",
                "external-tools",
                "--probe",
                "gnat_actions"
            ]),
            0
        );
    }

    #[test]
    fn strict_permissive_without_probe_exits_zero() {
        assert_eq!(run_from(["bhf", "--profile", "strict-permissive"]), 0);
    }

    #[test]
    fn rules_list_exits_zero() {
        assert_eq!(run_from(["bhf", "rules", "list"]), 0);
    }

    #[test]
    fn rules_show_known_id_exits_zero() {
        assert_eq!(run_from(["bhf", "rules", "show", "BHF-201"]), 0);
    }

    #[test]
    fn rules_show_unknown_id_exits_two() {
        assert_eq!(run_from(["bhf", "rules", "show", "BHF-999-unknown"]), 2);
    }

    #[test]
    fn license_audit_subcommand_exits_zero_for_current_repo() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(
            run_from(vec![
                OsString::from("bhf"),
                OsString::from("license-audit"),
                OsString::from("--profile"),
                OsString::from("strict-permissive"),
                OsString::from("--root"),
                root.into_os_string(),
            ]),
            0
        );
    }

    #[test]
    fn generate_harness_wrong_kind_reaches_subcommand_handler() {
        assert_eq!(
            run_from([
                "bhf",
                "generate-harness",
                "src/pkg.adb",
                "--kind",
                "servant_direct"
            ]),
            1
        );
    }

    #[test]
    fn fake_corba_subcommand_writes_generated_files() {
        let temp = temp_dir("fake-corba-success");
        let work_dir = create_minimal_work_dir(&temp);
        fs::write(
            work_dir.join("src_instrumented/bar_impl.adb"),
            "with PortableServer;\npackage body Bar_Impl is\nbegin\n   raise Foo.BadInput;\nexception\n   when Foo.BadInput => null;\nend Bar_Impl;\n",
        )
        .expect("CORBA-like source is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("fake_corba/corba.ads").is_file());
        assert!(work_dir.join("fake_corba/portableserver.ads").is_file());
        assert!(work_dir.join("fake_corba/foo.ads").is_file());
    }

    #[test]
    fn fake_corba_subcommand_writes_idl_mapping_files() {
        let temp = temp_dir("fake-corba-idl");
        let work_dir = create_minimal_work_dir(&temp);
        let idl_path = temp.join("demo.idl");
        fs::write(
            &idl_path,
            "module Demo { interface Calculator { long Add(in long Left, in long Right); }; };",
        )
        .expect("IDL fixture is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("fake_corba/corba.ads").is_file());
        assert!(work_dir.join("fake_corba/corba-any.ads").is_file());
        assert!(work_dir
            .join("fake_corba/demo-calculator-helper.ads")
            .is_file());
        assert!(work_dir
            .join("fake_corba/demo-calculator-skel.ads")
            .is_file());
        assert!(work_dir
            .join("fake_corba/demo-calculator-stub.ads")
            .is_file());
    }

    #[test]
    fn fake_corba_subcommand_passes_idl_defines_to_preprocessor() {
        let temp = temp_dir("fake-corba-idl-define");
        let work_dir = create_minimal_work_dir(&temp);
        let idl_path = temp.join("cyclone_style.idl");
        fs::write(
            &idl_path,
            "#if defined(__IDLC__)\nmodule Demo { interface Chosen {}; };\n#else\n#define C_HELPER(x) x\n#endif\n",
        )
        .expect("IDL fixture is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
            "--idl-define",
            "__IDLC__",
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("fake_corba/demo-chosen-helper.ads").is_file());
    }

    #[test]
    fn fake_corba_subcommand_writes_idl_mapping_without_src_instrumented() {
        let temp = temp_dir("fake-corba-idl-only");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&work_dir).expect("work dir is created");
        let idl_path = temp.join("demo.idl");
        fs::write(
            &idl_path,
            "module Demo { interface Calculator { long Add(in long Left, in long Right); }; };",
        )
        .expect("IDL fixture is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("fake_corba/corba.ads").is_file());
        assert!(work_dir.join("fake_corba/corba-any.ads").is_file());
        assert!(work_dir
            .join("fake_corba/demo-calculator-helper.ads")
            .is_file());
    }

    #[test]
    fn fake_corba_subcommand_passes_idl_include_dirs() {
        let temp = temp_dir("fake-corba-idl-include-dir");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&work_dir).expect("work dir is created");
        let include_dir = temp.join("idl/includes");
        fs::create_dir_all(&include_dir).expect("include dir is created");
        fs::write(
            include_dir.join("shared.idl"),
            "module Shared { interface Service {}; };",
        )
        .expect("included IDL is written");
        let idl_path = temp.join("root.idl");
        fs::write(
            &idl_path,
            "#include \"shared.idl\"\nmodule Demo { interface Calculator {}; };",
        )
        .expect("root IDL is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
            "--idl-include-dir",
            include_dir.to_str().expect("include dir path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir
            .join("fake_corba/shared-service-helper.ads")
            .is_file());
        assert!(work_dir
            .join("fake_corba/demo-calculator-helper.ads")
            .is_file());
    }

    #[test]
    fn fake_corba_subcommand_recovers_from_missing_idl_include() {
        let temp = temp_dir("fake-corba-idl-missing-include");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&work_dir).expect("work dir is created");
        let idl_path = temp.join("root.idl");
        fs::write(
            &idl_path,
            "#include \"external/missing.idl\"\nmodule Demo { interface Calculator {}; };",
        )
        .expect("root IDL is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir
            .join("fake_corba/demo-calculator-helper.ads")
            .is_file());
    }

    #[test]
    fn fake_corba_subcommand_recovers_from_unsupported_idl_if_expression() {
        let temp = temp_dir("fake-corba-idl-unsupported-if");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&work_dir).expect("work dir is created");
        let idl_path = temp.join("root.idl");
        fs::write(
            &idl_path,
            "#if VENDOR_FLAG(1)\nmodule Disabled { interface Hidden {}; };\n#endif\nmodule Demo { interface Calculator {}; };",
        )
        .expect("root IDL is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir
            .join("fake_corba/demo-calculator-helper.ads")
            .is_file());
        assert!(!work_dir
            .join("fake_corba/disabled-hidden-helper.ads")
            .is_file());
    }

    #[test]
    fn fake_corba_subcommand_preserves_scanned_any_operations_with_idl_mapping() {
        let temp = temp_dir("fake-corba-idl-any");
        let work_dir = create_minimal_work_dir(&temp);
        fs::write(
            work_dir.join("src_instrumented/any_client.adb"),
            "with CORBA.Any;\npackage body Any_Client is\n   procedure Touch (A : in out CORBA.Any.Value) is\n      TC : CORBA.Any.TypeCode := CORBA.Any.Get_Type (A);\n   begin\n      CORBA.Any.Set_Type (A, TC);\n   end Touch;\nend Any_Client;\n",
        )
        .expect("Any client source is written");
        let idl_path = temp.join("demo.idl");
        fs::write(&idl_path, "module Demo { interface Calculator {}; };")
            .expect("IDL fixture is written");

        let exit = run_from([
            "bhf",
            "fake-corba",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--idl",
            idl_path.to_str().expect("IDL path is utf-8"),
        ]);

        let any_ads = fs::read_to_string(work_dir.join("fake_corba/corba-any.ads"))
            .expect("CORBA Any spec is readable");
        assert_eq!(exit, 0);
        assert!(any_ads.contains("function Get_Type"));
        assert!(any_ads.contains("procedure Set_Type"));
        assert!(work_dir.join("fake_corba/corba-any.adb").is_file());
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_discovers_compiler_and_invokes_build() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-success");
        let work_dir = create_minimal_work_dir(&temp);
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let log_path = temp.join("build-args.log");
        let _path = PathEnvGuard::prepend(&bin_dir);
        let _log = EnvVarGuard::set("BHF_BUILD_LOG", log_path.as_os_str());

        let exit = run_from(["bhf", "build", work_dir.to_str().expect("utf-8 work dir")]);

        let argv = fs::read_to_string(log_path).expect("build argv log is readable");
        assert_eq!(exit, 0);
        assert!(argv.contains("-P"));
        assert!(argv.contains("bhf_build.gpr"));
        assert!(work_dir.join("build/H-TEST/bhf_build.gpr").is_file());
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_includes_fake_corba_source_root_when_present() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-fake-corba-root");
        let work_dir = create_minimal_work_dir(&temp);
        let fake_dir = work_dir.join("fake_corba");
        fs::create_dir_all(&fake_dir).expect("fake CORBA directory is created");
        fs::write(fake_dir.join("corba.ads"), "package CORBA is end CORBA;\n")
            .expect("fake CORBA source is written");
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from([
            "bhf",
            "build",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        let project = fs::read_to_string(work_dir.join("build/H-TEST/bhf_build.gpr"))
            .expect("project file is readable");
        assert!(project.contains("fake_corba"));
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_writes_build_local_runtime_project() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-local-runtime");
        let work_dir = create_minimal_work_dir(&temp);
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from([
            "bhf",
            "build",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        assert_eq!(exit, 0);
        let build_dir = work_dir.join("build/H-TEST");
        let project =
            fs::read_to_string(build_dir.join("bhf_build.gpr")).expect("project file is readable");
        let runtime_project = fs::read_to_string(build_dir.join("adafuzz_runtime.gpr"))
            .expect("build-local runtime project is readable");
        assert!(project.contains("with \"adafuzz_runtime.gpr\";"));
        assert!(!project.contains("ada_runtime/adafuzz.gpr"));
        assert!(runtime_project.contains("for Object_Dir use \"adafuzz_obj\";"));
        assert!(runtime_project.contains("for Library_Dir use \"adafuzz_lib\";"));
        assert!(build_dir
            .join("adafuzz_runtime_src/adafuzz-probe.adb")
            .is_file());
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_instruments_target_with_trace_pc_but_not_runtime() {
        // #412: a real `bhf build` must produce a self-consistent coverage
        // wiring — the runtime project is NEVER coverage-instrumented (that would
        // make the trace-pc callback recurse) yet DOES build C (so adafuzz_cov.c
        // ships in the archive), and the target compile carries
        // `-fsanitize-coverage=trace-pc` EXACTLY when the coverage sentinel is
        // written (both derive from the same capability decision). Asserting the
        // invariant — rather than re-probing the host gcc, which races with this
        // test's restricted PATH and the build's cached probe — keeps the test
        // deterministic regardless of whether the host gcc supports trace-pc.
        // Deterministic positive/negative rendering is covered by build.rs unit
        // tests; coverage_edges>0 end-to-end by tests/auto_ada_coverage.rs.
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-trace-pc-instrumentation");
        let work_dir = create_minimal_work_dir(&temp);
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from([
            "bhf",
            "build",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);
        assert_eq!(exit, 0);

        let build_dir = work_dir.join("build/H-TEST");
        let project =
            fs::read_to_string(build_dir.join("bhf_build.gpr")).expect("project file is readable");
        let runtime_project = fs::read_to_string(build_dir.join("adafuzz_runtime.gpr"))
            .expect("build-local runtime project is readable");
        let sentinel = build_dir.join(".bhf_ada_cov");

        // The runtime project must never carry a coverage flag (the comment is
        // worded to avoid the literal token, so this match is unambiguous) and
        // must build C for the callback.
        assert!(
            !runtime_project.contains("-fsanitize-coverage"),
            "runtime project must never be coverage-instrumented:\n{runtime_project}"
        );
        assert!(
            runtime_project.contains("for Languages use (\"Ada\", \"C\")"),
            "runtime project must build C for the trace-pc callback:\n{runtime_project}"
        );

        // The Ada lane only ever uses trace-pc, never the unsupported guard form.
        assert!(
            !project.contains("trace-pc-guard"),
            "Ada must use trace-pc, not trace-pc-guard:\n{project}"
        );
        // The target's trace-pc flag and the coverage sentinel are written from
        // the same decision, so they must always agree.
        assert_eq!(
            project.contains("-fsanitize-coverage=trace-pc"),
            sentinel.is_file(),
            "trace-pc flag in Bhf_Build must match the coverage sentinel:\n{project}"
        );
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_writes_cross_attributes_and_uses_prefixed_probe() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-cross-toolchain");
        let work_dir = create_minimal_work_dir(&temp);
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(
            &bin_dir.join("aarch64-linux-gnu-gprbuild"),
            fake_build_compiler_script(),
        );
        write_executable(
            &bin_dir.join("aarch64-linux-gnu-gnat"),
            fake_raw_gnat_canary_script(),
        );
        // A prefixed gnatmake, when there is one, runs the canary instead of
        // gnat; fake that too, so a host with a real AArch64 GNAT on PATH
        // does not run its own.
        write_executable(
            &bin_dir.join("aarch64-linux-gnu-gnatmake"),
            fake_raw_gnat_canary_script(),
        );
        let build_log_path = temp.join("build-args.log");
        let gnat_log_path = temp.join("raw-gnat.log");
        let _path = PathEnvGuard::prepend(&bin_dir);
        let _build_log = EnvVarGuard::set("BHF_BUILD_LOG", build_log_path.as_os_str());
        let _gnat_log = EnvVarGuard::set("BHF_RAW_GNAT_LOG", gnat_log_path.as_os_str());

        let exit = run_from([
            "bhf",
            "build",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--target",
            "aarch64-linux-gnu",
            "--runtime",
            "ravenscar-full",
            "--toolchain",
            "aarch64-linux-gnu",
        ]);

        let project = fs::read_to_string(work_dir.join("build/H-TEST/bhf_build.gpr"))
            .expect("project file is readable");
        let build_argv = fs::read_to_string(build_log_path).expect("build argv log is readable");
        let gnat_argv = fs::read_to_string(gnat_log_path).expect("raw gnat log is readable");
        assert_eq!(exit, 0);
        assert!(project.contains("for Target use \"aarch64-linux-gnu\";"));
        assert!(project.contains("for Runtime (\"Ada\") use \"ravenscar-full\";"));
        // The prefix locates the tools; it is not a gprconfig compiler name.
        assert!(!project.contains("Toolchain_Name"), "{project}");
        assert!(build_argv.contains("bhf_build.gpr"));
        assert!(gnat_argv.contains("aarch64-linux-gnu-gnat"));
        assert!(gnat_argv.contains("-gnatc"));
    }

    /// `bhf build --config` reads the `[toolchain.ada]` table: an explicit
    /// gprbuild, the runtime, extra switches and the probe backend reach the
    /// generated project, and the prefix supplies its Target.
    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_reads_the_ada_toolchain_from_a_config_file() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-ada-toolchain-config");
        let work_dir = create_minimal_work_dir(&temp);
        let tools = temp.join("tools");
        fs::create_dir_all(&tools).expect("tool directory is created");
        write_executable(&tools.join("my-gprbuild"), fake_build_compiler_script());
        write_executable(&tools.join("my-gnat"), fake_raw_gnat_canary_script());
        let build_log_path = temp.join("build-args.log");
        let _build_log = EnvVarGuard::set("BHF_BUILD_LOG", build_log_path.as_os_str());
        let config = temp.join("bhf.toml");
        // A target-side probe backend belongs to a build for the target (a
        // host build with one is refused: nothing would read its events).
        let foreign = if std::env::consts::ARCH == "aarch64" {
            "x86_64-linux-gnu"
        } else {
            "aarch64-linux-gnu"
        };
        fs::write(
            &config,
            format!(
                "[toolchain.ada]\n\
                 gprbuild = \"tools/my-gprbuild\"\n\
                 gnat = \"tools/my-gnat\"\n\
                 prefix = \"{foreign}\"\n\
                 runtime = \"light\"\n\
                 switches = [\"-O1\", \"-gnatVa\"]\n\
                 probe-backend = \"memory_buffer\"\n"
            ),
        )
        .expect("config is written");

        let exit = run_from([
            "bhf",
            "build",
            work_dir.to_str().expect("work dir path is utf-8"),
            "--config",
            config.to_str().expect("config path is utf-8"),
        ]);

        let project = fs::read_to_string(work_dir.join("build/H-TEST/bhf_build.gpr"))
            .expect("project file is readable");
        assert_eq!(exit, 0, "{project}");
        assert!(
            project.contains(&format!("for Target use \"{foreign}\";")),
            "{project}"
        );
        assert!(
            project.contains("for Runtime (\"Ada\") use \"light\";"),
            "{project}"
        );
        assert!(!project.contains("Toolchain_Name"), "{project}");
        assert!(project.contains("\"-O1\", \"-gnatVa\""), "{project}");
        let build_argv = fs::read_to_string(build_log_path).expect("build argv log is readable");
        assert!(build_argv.contains("bhf_build.gpr"), "{build_argv}");
        let probe_body =
            fs::read_to_string(work_dir.join("build/H-TEST/adafuzz_runtime_src/adafuzz-probe.adb"))
                .expect("selected probe body is readable");
        assert!(probe_body.contains("adafuzz_probe_memory_buffer"));
    }

    /// The argv of a `bhf build` of the minimal Ada harness in `work_dir` with
    /// `--probe-backend <backend>`, through fake `gprbuild`/`gnat` tools
    /// written under `temp`, for another target when `foreign`.
    #[cfg(unix)]
    fn foreign_ada_build_argv(
        temp: &Path,
        work_dir: &Path,
        backend: &str,
        foreign: bool,
    ) -> Vec<String> {
        let tools = temp.join("tools");
        fs::create_dir_all(&tools).expect("tool directory is created");
        let gprbuild = tools.join("my-gprbuild");
        let gnat = tools.join("my-gnat");
        write_executable(&gprbuild, fake_build_compiler_script());
        write_executable(&gnat, fake_raw_gnat_canary_script());
        let mut argv: Vec<String> = ["bhf", "build"].map(str::to_owned).to_vec();
        argv.push(work_dir.to_string_lossy().into_owned());
        if foreign {
            let target = if std::env::consts::ARCH == "aarch64" {
                "x86_64-linux-gnu"
            } else {
                "aarch64-linux-gnu"
            };
            argv.extend(["--target".to_owned(), target.to_owned()]);
        }
        argv.extend([
            "--ada-gprbuild".to_owned(),
            gprbuild.to_string_lossy().into_owned(),
            "--ada-gnat".to_owned(),
            gnat.to_string_lossy().into_owned(),
            "--probe-backend".to_owned(),
            backend.to_owned(),
        ]);
        argv
    }

    /// A target-side probe backend for an Ada harness built for this host is
    /// refused, from the flag as from the config file: a host run never
    /// reads the events it keeps on the target.
    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_refuses_a_target_side_probe_backend_for_a_host_build() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-host-memory-buffer-probe");
        let work_dir = create_minimal_work_dir(&temp);

        let exit = run_from(foreign_ada_build_argv(
            &temp,
            &work_dir,
            "memory_buffer",
            false,
        ));

        assert_eq!(exit, 2);
        assert!(
            !work_dir.join("build/H-TEST/adafuzz_runtime_src").exists(),
            "nothing is staged for a refused build"
        );
    }

    /// `--probe-backend` given on the command line wins over the config
    /// file's `toolchain.ada.probe-backend`, its default value `host_file`
    /// included: for a host build (which the config's target-side backend
    /// alone would refuse) and for a build for another target.
    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_probe_backend_flag_beats_the_config_even_at_its_default() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        for foreign in [false, true] {
            let temp = temp_dir(&format!("build-probe-backend-flag-{foreign}"));
            let work_dir = create_minimal_work_dir(&temp);
            let config = temp.join("bhf.toml");
            fs::write(
                &config,
                "[toolchain.ada]\nprobe-backend = \"memory_buffer\"\n",
            )
            .expect("config is written");
            let mut argv = foreign_ada_build_argv(&temp, &work_dir, "host_file", foreign);
            argv.extend(["--config".to_owned(), config.to_string_lossy().into_owned()]);

            let exit = run_from(argv);

            assert_eq!(exit, 0, "foreign target: {foreign}");
            let probe_body = fs::read_to_string(
                work_dir.join("build/H-TEST/adafuzz_runtime_src/adafuzz-probe.adb"),
            )
            .expect("selected probe body is readable");
            assert!(
                probe_body.contains("Ada.Streams.Stream_IO"),
                "foreign target: {foreign}: the host-file probe body is staged"
            );
            assert!(
                !probe_body.contains("adafuzz_probe_memory_buffer"),
                "foreign target: {foreign}"
            );
        }
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_writes_memory_buffer_probe_backend() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-memory-buffer-probe");
        let work_dir = create_minimal_work_dir(&temp);
        // A target-side backend belongs to a build for another target.
        let exit = run_from(foreign_ada_build_argv(
            &temp,
            &work_dir,
            "memory_buffer",
            true,
        ));

        assert_eq!(exit, 0);
        let build_dir = work_dir.join("build/H-TEST");
        let runtime_project = fs::read_to_string(build_dir.join("adafuzz_runtime.gpr"))
            .expect("runtime project is readable");
        let probe_body =
            fs::read_to_string(build_dir.join("adafuzz_runtime_src/adafuzz-probe.adb"))
                .expect("selected probe body is readable");
        assert!(runtime_project.contains("adafuzz_runtime_src"));
        assert!(probe_body.contains("adafuzz_probe_memory_buffer"));
        assert!(!probe_body.contains("Ada.Streams.Stream_IO"));
        assert!(!probe_body.contains("Ada.Environment_Variables"));
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_writes_semihosting_probe_backend() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-semihosting-probe");
        let work_dir = create_minimal_work_dir(&temp);
        // A target-side backend belongs to a build for another target.
        let exit = run_from(foreign_ada_build_argv(
            &temp,
            &work_dir,
            "semihosting",
            true,
        ));

        assert_eq!(exit, 0);
        let build_dir = work_dir.join("build/H-TEST");
        let probe_body =
            fs::read_to_string(build_dir.join("adafuzz_runtime_src/adafuzz-probe.adb"))
                .expect("selected probe body is readable");
        assert!(probe_body.contains("adafuzz_semihosting_write"));
        assert!(probe_body.contains("Semihosting_File_Descriptor"));
        assert!(!probe_body.contains("Ada.Streams.Stream_IO"));
        assert!(!probe_body.contains("Ada.Environment_Variables"));
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_writes_stub_probe_backend() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-stub-probe");
        let work_dir = create_minimal_work_dir(&temp);
        // A target-side backend belongs to a build for another target.
        let exit = run_from(foreign_ada_build_argv(&temp, &work_dir, "stub", true));

        assert_eq!(exit, 0);
        let build_dir = work_dir.join("build/H-TEST");
        let probe_body =
            fs::read_to_string(build_dir.join("adafuzz_runtime_src/adafuzz-probe.adb"))
                .expect("selected probe body is readable");
        assert!(probe_body.contains("Ada.Command_Line.Set_Exit_Status"));
        assert!(probe_body.contains("Exit_Result_Class"));
        assert!(!probe_body.contains("Ada.Streams.Stream_IO"));
        assert!(!probe_body.contains("Ada.Environment_Variables"));
        assert!(!probe_body.contains("adafuzz_semihosting_write"));
        assert!(!probe_body.contains("adafuzz_probe_memory_buffer"));
    }

    // `build_subcommand_returns_two_when_no_compiler_present` lives in
    // `tests/cli_no_compiler.rs`: an empty PATH cannot be installed process-wide
    // without breaking tests running concurrently (see `PathEnvGuard::prepend`).

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn build_subcommand_returns_three_when_work_dir_missing() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("build-missing-work");
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let missing = temp.join("missing-work");
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from(["bhf", "build", missing.to_str().expect("utf-8 work dir")]);

        assert_eq!(exit, 3);
    }

    // `stub_subcommand_returns_two_when_no_compiler` lives in
    // `tests/cli_no_compiler.rs`, for the same reason as the `build` case above.

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn stub_subcommand_returns_three_when_work_dir_missing() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("stub-missing-work");
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let missing = temp.join("missing-work");
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from(["bhf", "stub", missing.to_str().expect("utf-8 work dir")]);

        assert_eq!(exit, 3);
    }

    // The fake `gprbuild` is a POSIX shell script.
    #[cfg(unix)]
    #[test]
    fn stub_subcommand_writes_manifest_on_success() {
        let _lock = PATH_LOCK.lock().expect("path lock is acquired");
        let temp = temp_dir("stub-success");
        let work_dir = create_minimal_work_dir(&temp);
        let bin_dir = temp.join("bin");
        fs::create_dir_all(&bin_dir).expect("fake compiler bin directory is created");
        write_executable(&bin_dir.join("gprbuild"), fake_build_compiler_script());
        let _path = PathEnvGuard::prepend(&bin_dir);

        let exit = run_from(["bhf", "stub", work_dir.to_str().expect("utf-8 work dir")]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("generated_stubs/manifest.json").is_file());
    }

    #[test]
    fn clean_subcommand_deletes_selected_owned_subtrees() {
        let temp = temp_dir("clean-selected");
        let work_dir = temp.join("bhf_work");
        for name in ["build", "corpus", "queue", "reports", "findings"] {
            fs::create_dir_all(work_dir.join(name)).expect("owned subtree is created");
        }
        fs::write(work_dir.join("notes.txt"), "keep").expect("unowned file is written");

        let exit = run_from([
            "bhf",
            "clean",
            work_dir.to_str().expect("work dir is utf-8"),
            "--build",
            "--corpus",
            "--reports",
        ]);

        assert_eq!(exit, 0);
        assert!(!work_dir.join("build").exists());
        assert!(!work_dir.join("corpus").exists());
        assert!(!work_dir.join("queue").exists());
        assert!(!work_dir.join("reports").exists());
        assert!(work_dir.join("findings").is_dir());
        assert!(work_dir.join("notes.txt").is_file());
    }

    #[test]
    fn clean_subcommand_all_deletes_findings_and_generated_subtrees() {
        let temp = temp_dir("clean-all");
        let work_dir = temp.join("bhf_work");
        for name in [
            "build",
            "corpus",
            "queue",
            "reports",
            "harnesses",
            "generated_harnesses",
            "generated_stubs",
            "fake_corba",
            "src_instrumented",
            "findings",
        ] {
            fs::create_dir_all(work_dir.join(name)).expect("owned subtree is created");
        }
        fs::write(work_dir.join("notes.txt"), "keep").expect("unowned file is written");

        let exit = run_from([
            "bhf",
            "clean",
            work_dir.to_str().expect("work dir is utf-8"),
            "--all",
        ]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("notes.txt").is_file());
        assert_eq!(
            fs::read_dir(&work_dir).expect("work dir remains").count(),
            1
        );
    }

    #[test]
    fn clean_subcommand_without_scope_is_noop() {
        let temp = temp_dir("clean-noop");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(work_dir.join("build")).expect("build subtree is created");

        let exit = run_from(["bhf", "clean", work_dir.to_str().expect("utf-8")]);

        assert_eq!(exit, 0);
        assert!(work_dir.join("build").is_dir());
    }

    #[test]
    fn clean_subcommand_missing_workdir_returns_three() {
        let temp = temp_dir("clean-missing");
        let missing = temp.join("missing-work");

        let exit = run_from(["bhf", "clean", missing.to_str().expect("utf-8")]);

        assert_eq!(exit, 3);
    }

    #[test]
    fn scan_subcommand_writes_scan_index_json() {
        let temp = temp_dir("scan-index");
        let source_dir = temp.join("src");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&source_dir).expect("source directory is created");
        fs::write(
            source_dir.join("demo.adb"),
            "procedure Demo (Input : in String) is\nbegin\n   raise Constraint_Error;\nend Demo;\n",
        )
        .expect("Ada source is written");

        let exit = run_from([
            "bhf",
            "scan",
            source_dir.to_str().expect("source dir path is utf-8"),
            "--work-dir",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        let index = fs::read_to_string(work_dir.join("scan_index.json"))
            .expect("scan index JSON is written");
        let json: serde_json::Value = serde_json::from_str(&index).expect("scan index is JSON");
        assert_eq!(exit, 0);
        assert_eq!(json["schema_version"], 3);
        assert_eq!(json["total_files"], 1);
        assert_eq!(json["total_subprograms"], 1);
        assert_eq!(json["total_raises"], 1);
        assert_eq!(json["skipped"].as_array().expect("skipped array").len(), 0);
        assert!(json["files"][0]["path"]
            .as_str()
            .expect("file path is a string")
            .ends_with("demo.adb"));
        assert_eq!(json["files"][0]["language"], "ada");
        assert_eq!(json["files"][0]["target_details"][0]["name"], "demo");
        assert_eq!(json["files"][0]["target_details"][0]["line"], 1);
        assert!(json["files"][0]["target_details"][0]["score"].is_number());
    }

    #[test]
    fn scan_subcommand_transcodes_non_utf8_ada_files() {
        let temp = temp_dir("scan-transcodes-non-utf8");
        let source_dir = temp.join("src");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&source_dir).expect("source directory is created");
        fs::write(
            source_dir.join("good.adb"),
            "procedure Good is begin null; end Good;\n",
        )
        .expect("Ada source is written");
        // A Latin-1 byte (0xFF) in a comment must not drop the whole file:
        // legacy Ada is routinely non-UTF-8, and `Legacy` is a real target.
        fs::write(
            source_dir.join("legacy.adb"),
            b"procedure Legacy is\n-- \xFF\nbegin\n   null;\nend Legacy;\n",
        )
        .expect("legacy source is written");

        let exit = run_from([
            "bhf",
            "scan",
            source_dir.to_str().expect("source dir path is utf-8"),
            "--work-dir",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        let index = fs::read_to_string(work_dir.join("scan_index.json"))
            .expect("scan index JSON is written");
        let json: serde_json::Value = serde_json::from_str(&index).expect("scan index is JSON");
        assert_eq!(exit, 0);
        // Both files are scanned and nothing is skipped for encoding.
        assert_eq!(json["total_files"], 2);
        assert_eq!(json["skipped"].as_array().expect("skipped array").len(), 0);
        let scanned_legacy = json["files"]
            .as_array()
            .expect("files array")
            .iter()
            .any(|f| {
                f["path"]
                    .as_str()
                    .map(|p| p.ends_with("legacy.adb"))
                    .unwrap_or(false)
            });
        assert!(
            scanned_legacy,
            "transcoded legacy.adb should be scanned: {json}"
        );
    }

    #[test]
    fn scan_subcommand_returns_one_when_nothing_parseable() {
        let temp = temp_dir("scan-empty");
        let source_dir = temp.join("src");
        let work_dir = temp.join("bhf_work");
        fs::create_dir_all(&source_dir).expect("source directory is created");
        fs::write(source_dir.join("README.md"), "not Ada").expect("non-Ada file is written");

        let exit = run_from([
            "bhf",
            "scan",
            source_dir.to_str().expect("source dir path is utf-8"),
            "--work-dir",
            work_dir.to_str().expect("work dir path is utf-8"),
        ]);

        let index = fs::read_to_string(work_dir.join("scan_index.json"))
            .expect("scan index JSON is written");
        let json: serde_json::Value = serde_json::from_str(&index).expect("scan index is JSON");
        assert_eq!(exit, 1);
        assert_eq!(json["total_files"], 0);
        assert_eq!(json["files"].as_array().expect("files array").len(), 0);
    }

    fn create_minimal_work_dir(parent: &Path) -> PathBuf {
        let work_dir = parent.join("bhf_work");
        let source_dir = work_dir.join("src_instrumented");
        let harness_dir = work_dir.join("generated_harnesses/H-TEST");
        fs::create_dir_all(&source_dir).expect("instrumented source directory is created");
        fs::create_dir_all(&harness_dir).expect("harness directory is created");
        fs::write(
            source_dir.join("pkg.adb"),
            "procedure Pkg is begin null; end Pkg;\n",
        )
        .expect("instrumented source is written");
        fs::write(
            harness_dir.join("main.adb"),
            "procedure Main is begin null; end Main;\n",
        )
        .expect("harness main is written");
        work_dir
    }

    fn temp_dir(name: &str) -> crate::test_support::TestDir {
        crate::test_support::TestDir::new(&format!("cli-{name}"))
    }

    #[cfg(unix)]
    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).expect("fake compiler is written");
        make_executable(path);
    }

    #[cfg(unix)]
    fn fake_build_compiler_script() -> &'static str {
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '%s\n' 'GNATMAKE 13.2.0 20240106 (experimental)' 'Target: x86_64-pc-linux-gnu' 'Runtime: default'
  exit 0
fi

if [ "$1" = "-P" ]; then
  if [ -n "$BHF_BUILD_LOG" ]; then
    printf '%s\n' "$@" > "$BHF_BUILD_LOG"
  fi
  printf '%s\n' 'build ok'
  exit 0
fi

exit 0
"#
    }

    #[cfg(unix)]
    fn fake_raw_gnat_canary_script() -> &'static str {
        r#"#!/bin/sh
if [ -n "$BHF_RAW_GNAT_LOG" ]; then
  printf '%s\n' "$0" "$@" > "$BHF_RAW_GNAT_LOG"
fi

if [ "$#" -eq 4 ] &&
   [ "$1" = "-c" ] &&
   [ "$2" = "-gnatc" ]; then
  exit 0
fi

printf 'unexpected raw gnat argv:' >&2
for arg in "$@"; do
  printf ' <%s>' "$arg" >&2
done
printf '\n' >&2
exit 1
"#
    }

    #[cfg(unix)]
    struct PathEnvGuard {
        original: Option<OsString>,
    }

    #[cfg(unix)]
    impl PathEnvGuard {
        /// PREPEND `path` to the process `PATH` for the duration of a test, so a fake
        /// tool written there is found ahead of the real one.
        ///
        /// It must prepend rather than REPLACE. `PATH` is process-global while cargo
        /// runs unit tests on many threads, so replacing it hid the real toolchain
        /// from every test running concurrently: a C++ header preflight that spawns
        /// `clang++` by name got `NotFound`, which the preflight reports as
        /// "unavailable" and the caller treats like "header is fine" — so a harness
        /// that should have been blocked was generated instead, failing
        /// `owner_translation_unit_only_header_is_rejected_before_harness_build`
        /// intermittently. Prepending keeps the fake tool authoritative without
        /// making the real ones unreachable.
        ///
        /// A test that needs a compiler to be genuinely ABSENT cannot use this; see
        /// `crates/cli/tests/cli_no_compiler.rs`, which runs the binary in a child
        /// process with its own environment.
        fn prepend(path: &Path) -> Self {
            let original = std::env::var_os("PATH");
            let joined = match &original {
                Some(existing) => {
                    let mut dirs = vec![path.to_path_buf()];
                    dirs.extend(std::env::split_paths(existing));
                    std::env::join_paths(dirs).expect("PATH entries are joinable")
                }
                None => path.as_os_str().to_owned(),
            };
            std::env::set_var("PATH", joined);
            Self { original }
        }
    }

    #[cfg(unix)]
    impl Drop for PathEnvGuard {
        fn drop(&mut self) {
            if let Some(original) = &self.original {
                std::env::set_var("PATH", original);
            } else {
                std::env::remove_var("PATH");
            }
        }
    }

    #[cfg(unix)]
    struct EnvVarGuard {
        key: &'static str,
        original: Option<OsString>,
    }

    #[cfg(unix)]
    impl EnvVarGuard {
        fn set<V>(key: &'static str, value: V) -> Self
        where
            V: AsRef<std::ffi::OsStr>,
        {
            let original = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, original }
        }
    }

    #[cfg(unix)]
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(original) = &self.original {
                std::env::set_var(self.key, original);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }

    #[cfg(unix)]
    fn make_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        let mut permissions = fs::metadata(path)
            .expect("fake compiler metadata is readable")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("fake compiler is executable");
    }
}
