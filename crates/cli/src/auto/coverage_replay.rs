// SPDX-License-Identifier: Apache-2.0

//! C/C++ line coverage for negative fuzz-confirmation.
//!
//! The interpreted lanes get executed-line sets for free from their tracers; the
//! compiled lanes don't. This builds a source-based-coverage variant of the harness
//! (`make cov` — clang `-fprofile-instr-generate -fcoverage-mapping`), replays the
//! fuzz corpus through it (each input a fresh process, so the profile flushes on
//! exit), merges the profiles with `llvm-profdata`, and exports the covered
//! `(file, line)` set with `llvm-cov`. The set is written to the harness's
//! `covered-lines.txt` — the SAME sidecar the interpreted lanes write — so
//! `confirm::mark_fuzz_exercised_findings` marks a C/C++ static finding whose line
//! the campaign PROVABLY executed (yet never crashed) as `fuzz_exercised`.
//!
//! The same replay writes the user's coverage report (#308) to
//! `results/coverage/<harness>/`: `lcov.info`, an HTML report under `html/`, and a
//! per-function table (`functions.txt`, `functions.json`), each cut to the files
//! under the sweep's source root, without bhf's harness and runtime, and the
//! comparisons the corpus reached but never passed (`blockers.json`,
//! `blockers.txt`, #309). An Ada harness, which GNAT instruments with
//! `-fsanitize-coverage=trace-pc` and no coverage mapping, gets the same
//! `lcov.info` and per-subprogram table from its edges (#310): the replay records
//! each edge's PC (`BHF_COV_PCS`), the binary's calls to the trace-pc callback
//! are the instrumented ones, and `addr2line` places both on Ada lines, which the
//! instrumented copies' line maps take back to the original source.
//!
//! Best-effort, never fatal: an empty corpus skips cleanly, and a run says which
//! harnesses it could not measure and why (no `llvm-cov` and `llvm-profdata` of the
//! release of the clang that built them, a failed coverage build).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::auto::build_probe;
use crate::auto::replays::{Replayed, Target};
use crate::auto::sanitizer_replay::ReplayBounds;
use crate::command_output::CutOff;
use crate::llvm_tools::{self, CoverageToolFinder, CoverageTools};

const MAX_INPUTS: usize = 2000;
const REPLAY_BUDGET: Duration = Duration::from_secs(30);
const BUILD_RECIPE_FILE: &str = "coverage-build-recipe.json";
const COVERAGE_DIAGNOSTIC_FILE: &str = "coverage-replay-diagnostic.txt";
/// What a run says is unmeasured when a replay is cut off.
const MEASURES: &str = "source coverage";
const EXPERT_ORACLE_FILE: &str = "expert-oracle.json";
const EXPERT_HARNESS_ENV: &str = "BHF_EXPERT_HARNESS";
const EXPERT_COVERAGE_ENV: &str = "BHF_EXPERT_COVERED_LINES";

/// The build recipe's current schema. Version 2 added what reaches `make`
/// through the environment besides the recovered sources and include dirs
/// (`AUTO_EXTRA_INCLUDES`/`AUTO_EXTRA_LDFLAGS`, the `[toolchain]` flags, the
/// compatibility flags and the compiler family); version 1 recipes still read.
pub(crate) const BUILD_RECIPE_SCHEMA: u32 = 2;

/// The exact recovered inputs that made the primary C/C++ harness link. Repair
/// sources and include roots otherwise live only in the attempt loop's memory;
/// invoking a naked `make cov` later silently drops them and either fails or,
/// worse, measures a smaller/stub-different program. `bhf capsule` rebuilds a
/// harness from the same record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CoverageBuildRecipe {
    schema_version: u32,
    native: bool,
    extra_sources: Vec<PathBuf>,
    extra_includes: Vec<PathBuf>,
    standard: Option<String>,
    /// The compiler bhf's cl front end ran (`cl`, `clang-cl`), for a harness
    /// built through it (the MSVC lane). `bhf capsule` rebuilds with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msvc_compiler: Option<String>,
    /// `AUTO_EXTRA_INCLUDES` as the build got it from the environment
    /// (`-include <header>`, `-D`, `-U`, `-I<dir>`, `-f...`), one word each.
    #[serde(default)]
    extra_compile_flags: Vec<String>,
    /// `AUTO_EXTRA_LDFLAGS` as the build got it from the environment.
    #[serde(default)]
    extra_ldflags: Vec<String>,
    /// The work dir's compatibility flags the Makefile took, per compiler
    /// family (`-fcommon` for C).
    #[serde(default)]
    compat_flags: CompatFlags,
    /// The `[toolchain]` flags the Makefile took, by make variable
    /// (`BHF_TOOLCHAIN_CFLAGS`, ...), one word each.
    #[serde(default)]
    toolchain: std::collections::BTreeMap<String, Vec<String>>,
    /// The family of the compiler that built it (`clang`, `gcc`, `msvc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compiler_family: Option<String>,
    /// Which command recorded it (`auto`, `build`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recorded_by: Option<String>,
}

/// Compatibility flags per compiler family.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CompatFlags {
    #[serde(default)]
    pub(crate) clang: Vec<String>,
    #[serde(default)]
    pub(crate) gcc: Vec<String>,
}

impl CompatFlags {
    /// The flags of `family` (clang's for MSVC, whose front end drops them).
    pub(crate) fn for_family(
        &self,
        family: harness_gen::compiler_family::CompilerFamily,
    ) -> &[String] {
        match family {
            harness_gen::compiler_family::CompilerFamily::Gcc => &self.gcc,
            _ => &self.clang,
        }
    }
}

/// What a successful C/C++ harness build used beyond its Makefile and the
/// environment the recipe reads itself.
pub(crate) struct RecipeBuild<'a> {
    /// The work dir whose compatibility fragments the Makefile includes.
    pub(crate) work_dir: &'a Path,
    pub(crate) extra_sources: &'a [PathBuf],
    pub(crate) extra_includes: &'a [PathBuf],
    /// The language standard the build used (`None`: the Makefile's default).
    pub(crate) standard: Option<String>,
    /// Built for this host (not with a cross compiler).
    pub(crate) native: bool,
    pub(crate) cpp: bool,
    pub(crate) compiler_family: Option<harness_gen::compiler_family::CompilerFamily>,
    /// `auto` or `build`.
    pub(crate) recorded_by: &'static str,
}

/// The words of an environment value as a make recipe reads them.
fn env_words(name: &str) -> Vec<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| crate::generate_harness::split_compile_command(&value))
        .unwrap_or_default()
}

/// The compatibility flags the work dir's fragments give a harness Makefile:
/// `C_COMPAT_FLAGS` from `c_compat.mk` for C (any compiler), and for C++ the
/// `CXX_COMPAT_FLAGS_CLANG`/`CXX_COMPAT_FLAGS_GCC` of `cxx_compat.mk`, each
/// compiler family's own spelling.
pub(crate) fn work_dir_compat_flags(work_dir: &Path, cpp: bool) -> CompatFlags {
    let read = |file: &str, variable: &str| -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(work_dir.join(file)) else {
            return Vec::new();
        };
        // The last assignment wins, as in make.
        text.lines()
            .rev()
            .find_map(|line| {
                let rest = line.strip_prefix(variable)?.trim_start();
                let rest = rest
                    .strip_prefix(":=")
                    .or_else(|| rest.strip_prefix("?="))
                    .or_else(|| rest.strip_prefix('='))?;
                Some(crate::generate_harness::split_compile_command(rest))
            })
            .unwrap_or_default()
    };
    if cpp {
        let file = crate::auto::attempt::CXX_COMPAT_FILE;
        CompatFlags {
            clang: read(file, "CXX_COMPAT_FLAGS_CLANG"),
            gcc: read(file, "CXX_COMPAT_FLAGS_GCC"),
        }
    } else {
        let flags = read("c_compat.mk", "C_COMPAT_FLAGS");
        CompatFlags {
            clang: flags.clone(),
            gcc: flags,
        }
    }
}

/// The runtime libraries a coverage build links beyond the C library: `libm`,
/// `libdl` and `libpthread` on Unix hosts. None on Windows, whose C runtime
/// holds them, and where `-lm` names an `m.lib` no SDK ships, which failed
/// every coverage lane there.
const COVERAGE_RUNTIME_LIBRARIES: &[&str] = if cfg!(windows) {
    &[]
} else {
    &["-lm", "-ldl", "-lpthread"]
};

/// Checkpoint the successful build closure while the repair loop still owns it.
/// Coverage replay consumes this recipe through the same make/build-context path
/// as the primary build, changing only the instrumentation lane to `cov`.
pub(crate) fn persist_build_recipe(harness_dir: &Path, build: &RecipeBuild) {
    let toolchain = std::env::vars()
        .filter(|(name, _)| name.starts_with("BHF_TOOLCHAIN_"))
        .map(|(name, _)| {
            let words = env_words(&name);
            (name, words)
        })
        .filter(|(_, words)| !words.is_empty())
        .collect();
    let recipe = CoverageBuildRecipe {
        schema_version: BUILD_RECIPE_SCHEMA,
        native: build.native,
        extra_sources: build.extra_sources.to_vec(),
        extra_includes: build.extra_includes.to_vec(),
        standard: build.standard.clone(),
        msvc_compiler: crate::msvc_cc::routed_compiler(),
        extra_compile_flags: env_words("AUTO_EXTRA_INCLUDES"),
        extra_ldflags: env_words("AUTO_EXTRA_LDFLAGS"),
        compat_flags: work_dir_compat_flags(build.work_dir, build.cpp),
        toolchain,
        compiler_family: build
            .compiler_family
            .map(|family| family.make_value().to_owned()),
        recorded_by: Some(build.recorded_by.to_owned()),
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&recipe) {
        let _ = crate::auto::report::atomic_write(&harness_dir.join(BUILD_RECIPE_FILE), &bytes);
    }
}

/// Record a build with `extra_sources`, as C of the standard gnu89.
#[cfg(all(test, unix))]
pub(crate) fn record_test_build(work_dir: &Path, harness_dir: &Path, extra_sources: &[PathBuf]) {
    let build = RecipeBuild {
        work_dir,
        extra_sources,
        extra_includes: &[],
        standard: Some("gnu89".to_owned()),
        native: true,
        cpp: false,
        compiler_family: None,
        recorded_by: "auto",
    };
    persist_build_recipe(harness_dir, &build);
}

pub(crate) fn clear_build_recipe(harness_dir: &Path) {
    let _ = std::fs::remove_file(harness_dir.join(BUILD_RECIPE_FILE));
}

fn read_build_recipe(harness_dir: &Path) -> Option<CoverageBuildRecipe> {
    let bytes = std::fs::read(harness_dir.join(BUILD_RECIPE_FILE)).ok()?;
    let recipe: CoverageBuildRecipe = serde_json::from_slice(&bytes).ok()?;
    ((1..=BUILD_RECIPE_SCHEMA).contains(&recipe.schema_version) && recipe.native).then_some(recipe)
}

/// The parts of a harness's fuzzed build that its Makefile does not name.
#[derive(Debug, Default)]
pub(crate) struct RecordedBuild {
    /// The files that repairs added: sources, and libraries of the project.
    pub(crate) extra_sources: Vec<PathBuf>,
    pub(crate) extra_includes: Vec<PathBuf>,
    pub(crate) standard: Option<String>,
}

impl RecordedBuild {
    /// Leave out the libraries, and return them.
    pub(crate) fn leave_out_libraries(&mut self) -> Vec<PathBuf> {
        let (sources, libraries) = std::mem::take(&mut self.extra_sources)
            .into_iter()
            .partition(|path| crate::generate_harness::is_c_family_source(path));
        self.extra_sources = sources;
        libraries
    }
}

/// The recorded fuzzed build of the harness in `harness_dir`: none for one that
/// was not built here, or for another platform.
pub(crate) fn recorded_build(harness_dir: &Path) -> Option<RecordedBuild> {
    let recipe = read_build_recipe(harness_dir)?;
    Some(RecordedBuild {
        extra_sources: recipe.extra_sources,
        extra_includes: recipe.extra_includes,
        standard: recipe.standard,
    })
}

fn write_coverage_diagnostic(hdir: &Path, message: &str) {
    let _ =
        crate::auto::report::atomic_write(&hdir.join(COVERAGE_DIAGNOSTIC_FILE), message.as_bytes());
}

fn diagnostic_tail(bytes: &[u8]) -> String {
    const MAX_BYTES: usize = 16 * 1024;
    let start = bytes.len().saturating_sub(MAX_BYTES);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Aggregate coverage across the harnesses a replay measured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoverageTotals {
    pub harnesses: usize,
    pub covered_lines: usize,
    pub instrumented_lines: usize,
    /// Comparisons the corpora reached and never passed (#309).
    pub blockers: usize,
    pub expert_oracles: usize,
    pub expert_parity_or_better: usize,
    pub expert_marginal_gaps: usize,
    pub expert_build_unavailable: usize,
    /// How many harnesses with a corpus could not be measured, by why.
    pub unavailable: std::collections::BTreeMap<String, usize>,
}

impl CoverageTotals {
    /// What to tell the operator about the harnesses that could not be
    /// measured, when there are any.
    pub fn unavailable_note(&self) -> Option<String> {
        let all: usize = self.unavailable.values().sum();
        let (reason, &commonest) = self.unavailable.iter().max_by_key(|(_, count)| **count)?;
        let others = if commonest < all {
            format!(" ({commonest} of them; the others: harnesses/<id>/{COVERAGE_DIAGNOSTIC_FILE})")
        } else {
            String::new()
        };
        Some(format!(
            "line coverage unavailable for {all} harness(es): {reason}{others}"
        ))
    }

    /// Fraction of instrumented lines the campaign executed, or `None` when
    /// nothing was instrumented — which is a different statement from 0%, and
    /// must not be reported as one.
    pub fn fraction(&self) -> Option<f64> {
        (self.instrumented_lines > 0)
            .then(|| self.covered_lines as f64 / self.instrumented_lines as f64)
    }
}

/// The compiler that `make cov` builds the harness in `hdir` with: `COV_CC` or
/// `COV_CXX` from the environment, else the Makefile's default.
fn coverage_compiler(hdir: &Path) -> String {
    let (variable, default) = if hdir.join("main.cpp").is_file() {
        ("COV_CXX", "clang++")
    } else {
        ("COV_CC", "clang")
    };
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

/// Build a target and replay its corpus under source coverage, writing its
/// executed `(file:line)` set to `<harness>/covered-lines.txt` and its
/// covered/instrumented counts to `coverage-summary.json`, and its report to
/// `results/coverage/<harness>/` ([`write_coverage_report`]), cut to the files
/// under `source_root`.
///
/// Native replay needs LLVM's coverage tools. An interpreted harness can
/// already own `covered-lines.txt`, however, and a caller can supply an expert
/// covered-line sidecar for any language. That portable oracle does not
/// disappear merely because llvm-cov is unavailable.
///
/// A native target is not measured when a run of its corpus is cut off, and
/// `bounds` is told.
pub(crate) fn measure(
    work_dir: &Path,
    target: &Target,
    llvm: &CoverageToolFinder,
    source_root: Option<&Path>,
    bounds: &ReplayBounds,
) -> CoverageTotals {
    let mut totals = CoverageTotals::default();
    match replay_one(work_dir, target, llvm, source_root, bounds) {
        Ok(Some((covered, instrumented, blockers))) => {
            totals.harnesses += 1;
            totals.covered_lines += covered;
            totals.instrumented_lines += instrumented;
            totals.blockers += blockers;
        }
        Ok(None) => {}
        Err(reason) => *totals.unavailable.entry(reason).or_default() += 1,
    }
    if let Some((covered, instrumented)) = replay_ada(work_dir, target, source_root, bounds) {
        totals.harnesses += 1;
        totals.covered_lines += covered;
        totals.instrumented_lines += instrumented;
    }
    if let Some(expert_coverage) = explicit_expert_coverage(&target.harness_id) {
        run_external_expert_coverage_oracle(&target.dir, &target.harness_id, &expert_coverage);
    }
    if let Some(verdict) = read_expert_oracle_verdict(&target.dir) {
        totals.expert_oracles += 1;
        match verdict.as_str() {
            "expert_parity" | "generated_exceeds_expert" => {
                totals.expert_parity_or_better += 1;
            }
            "expert_has_marginal_coverage" => totals.expert_marginal_gaps += 1,
            "expert_build_unavailable" => totals.expert_build_unavailable += 1,
            _ => {}
        }
    }
    totals
}

/// The coverage of all replayed targets together.
pub fn totals(replayed: &Replayed) -> CoverageTotals {
    let mut totals = CoverageTotals::default();
    for (_, seen) in replayed.targets() {
        let one = &seen.coverage;
        totals.harnesses += one.harnesses;
        totals.covered_lines += one.covered_lines;
        totals.instrumented_lines += one.instrumented_lines;
        totals.blockers += one.blockers;
        totals.expert_oracles += one.expert_oracles;
        totals.expert_parity_or_better += one.expert_parity_or_better;
        totals.expert_marginal_gaps += one.expert_marginal_gaps;
        totals.expert_build_unavailable += one.expert_build_unavailable;
        for (reason, count) in &one.unavailable {
            *totals.unavailable.entry(reason.clone()).or_default() += count;
        }
    }
    totals
}

/// Take the source-coverage builds of the projects' own libraries, to resolve
/// the archives of `sources` and link them. The harnesses of a project share
/// its build, and it is started over when one of its libraries fails: no other
/// harness may be linking against it meanwhile. `None` when `sources` has no
/// such archive.
fn take_coverage_archives(sources: &[PathBuf]) -> Option<MutexGuard<'static, ()>> {
    static ARCHIVES: Mutex<()> = Mutex::new(());
    sources
        .iter()
        .any(|source| build_probe::is_probe_static_library(source))
        .then(|| ARCHIVES.lock().unwrap_or_else(PoisonError::into_inner))
}

fn read_expert_oracle_verdict(hdir: &Path) -> Option<String> {
    let bytes = std::fs::read(hdir.join(EXPERT_ORACLE_FILE)).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get("verdict")?.as_str().map(ToOwned::to_owned)
}

/// The covered lines, the instrumented ones and the blockers of a native
/// target; `None` when there is nothing to measure, or a cut-off run, which
/// `bounds` tells. An error says why a target that has a corpus could not be
/// measured, and its diagnostic does too.
fn replay_one(
    work_dir: &Path,
    target: &Target,
    llvm: &CoverageToolFinder,
    source_root: Option<&Path>,
    bounds: &ReplayBounds,
) -> Result<Option<(usize, usize, usize)>, String> {
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    if !hdir.join("Makefile").is_file() {
        return Ok(None);
    }
    // Don't clobber a covered-lines set an interpreted lane already wrote.
    if hdir.join("covered-lines.txt").is_file() {
        return Ok(None);
    }
    // No recipe means no proof that coverage is built from the program that was
    // fuzzed. Report no measurement instead of producing a plausible but wrong
    // percentage. Cross-compiled recipes are rejected by `read_build_recipe`:
    // a host clang coverage build is not the target-platform program.
    let Some(recipe) = read_build_recipe(hdir) else {
        return Ok(None);
    };
    let _ = std::fs::remove_file(hdir.join(COVERAGE_DIAGNOSTIC_FILE));
    // Check for replay work before compiling a potentially large project-level
    // coverage archive. In particular, `--deps-only` writes a successful build
    // recipe but intentionally creates no corpus.
    let mut inputs = target.inputs();
    inputs.truncate(MAX_INPUTS);
    if inputs.is_empty() {
        return Ok(None);
    }

    let failed = |reason: String| {
        write_coverage_diagnostic(hdir, &format!("{reason}\n"));
        reason
    };
    let tools = llvm.of(&coverage_compiler(hdir)).map_err(|reason| {
        crate::auto::lanes::record(
            hdir,
            crate::auto::lanes::COVERAGE,
            crate::auto::lanes::LaneStatus::not_built(reason.clone()),
        );
        failed(reason)
    })?;
    let bin = build_main_cov(work_dir, target, &recipe)?;
    let deadline = Instant::now() + REPLAY_BUDGET;
    let prof_dir = hdir.join("cov_profraw");
    let _ = std::fs::remove_dir_all(&prof_dir);
    std::fs::create_dir_all(&prof_dir)
        .map_err(|error| failed(format!("no directory for the profiles: {error}")))?;
    let mut replayed = 0usize;
    for (i, path) in inputs.into_iter().enumerate() {
        if Instant::now() >= deadline {
            break;
        }
        replayed += 1;
        // Fresh process per input (argv[1]) so the profile flushes at exit.
        let (_, cut_off) = crate::command_output::bounded_replay_output(
            replay_command(&bin).arg(path).env(
                "LLVM_PROFILE_FILE",
                prof_dir.join(format!("cov-{i}.profraw")),
            ),
            Duration::from_secs(15),
        )
        .map_err(|error| failed(format!("main_cov did not run: {error}")))?;
        if let Some(cut_off) = cut_off {
            bounds.note_cut_off(MEASURES, harness_id, cut_off);
            return Ok(None);
        }
    }
    if replayed == 0 {
        return Ok(None);
    }

    // Merge the raw profiles, then export covered lines.
    let merged = hdir.join("cov.profdata");
    let raws: Vec<std::path::PathBuf> = std::fs::read_dir(&prof_dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "profraw"))
                .collect()
        })
        .unwrap_or_default();
    if raws.is_empty() {
        return Err(failed("main_cov wrote no coverage profile".to_owned()));
    }
    let merge = crate::command_output::output_with_timeout(
        Command::new(&tools.profdata)
            .arg("merge")
            .arg("-sparse")
            .args(&raws)
            .arg("-o")
            .arg(&merged),
        Duration::from_secs(300),
    )
    .map_err(|error| failed(format!("{}: {error}", tools.profdata.display())))?;
    if !merge.status.success() {
        let said = String::from_utf8_lossy(&merge.stderr);
        return Err(failed(tools.refusal(&said)));
    }
    let export = crate::command_output::output_with_timeout(
        Command::new(&tools.cov)
            .args(["export", "--format=lcov"])
            .arg(format!("-instr-profile={}", merged.display()))
            .arg(&bin),
        Duration::from_secs(300),
    )
    .map_err(|error| failed(format!("{}: {error}", tools.cov.display())))?;
    if !export.status.success() {
        let said = String::from_utf8_lossy(&export.stderr);
        return Err(failed(llvm_tools::failure(&tools.cov, &said)));
    }
    let export_text = String::from_utf8_lossy(&export.stdout);
    if export_text.contains("[bhf: subprocess output truncated]") {
        bhfeprintln!(
            "bhf: llvm-cov output for {harness_id} exceeded the bounded capture; \
             negative-confirmation coverage is partial"
        );
    }
    let measurement = parse_lcov_project(&export_text, hdir);
    let covered = measurement.covered;
    let instrumented = measurement.instrumented;
    let _ = std::fs::remove_dir_all(&prof_dir);
    let blockers = write_coverage_report(
        &ReportInputs {
            work_dir,
            hdir,
            harness_id,
            source_root,
            cov: &tools.cov,
            profile: &merged,
            binary: &bin,
        },
        &export_text,
    );
    if covered.is_empty() {
        return Ok(None);
    }
    // The denominator, next to the covered set. `1,400 lines covered` says
    // nothing without knowing whether the target has 2,000 or 200,000; the
    // zero-hit `DA:` records that carry it are dropped from the covered set, so
    // the count is recorded here, at the only place that sees them.
    let _ = std::fs::write(
        hdir.join("coverage-summary.json"),
        format!(
            "{{\n  \"harness_id\": \"{harness_id}\",\n  \"covered_lines\": {},\n  \
             \"instrumented_lines\": {instrumented}\n}}\n",
            covered.len()
        ),
    );
    std::fs::write(hdir.join("covered-lines.txt"), covered.join("\n"))
        .map_err(|error| failed(format!("covered-lines.txt: {error}")))?;
    run_expert_harness_oracle(
        hdir,
        harness_id,
        &recipe,
        &covered,
        instrumented,
        &measurement.instrumented_files,
        llvm,
    );
    Ok(Some((covered.len(), instrumented, blockers)))
}

/// Build the target's `main_cov` from the recipe of its fuzzed build. A build
/// that fails is recorded in the harness directory.
fn build_main_cov(
    work_dir: &Path,
    target: &Target,
    recipe: &CoverageBuildRecipe,
) -> Result<PathBuf, String> {
    let lost = |status: crate::auto::lanes::LaneStatus| {
        // Said in run.json, summary.txt and run.md, not only in the diagnostic.
        crate::auto::lanes::record(&target.dir, crate::auto::lanes::COVERAGE, status.clone());
        Err(status.reason.unwrap_or_default())
    };
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    let _archives = take_coverage_archives(&recipe.extra_sources);
    // A probe-built archive carries the primary fuzz lane's sanitizers and edge
    // instrumentation. Substitute the separately built source-coverage CMake
    // archive; passing the primary archive unchanged either fails on unresolved
    // sanitizer runtime symbols or silently omits the library from the coverage
    // denominator.
    let mut coverage_sources = recipe.extra_sources.clone();
    for source in &mut coverage_sources {
        if build_probe::is_probe_static_library(source) {
            let primary = source.clone();
            let Some(coverage) = build_probe::coverage_variant_for_probe_archive(&primary) else {
                let reason = format!(
                    "could not recover the source-coverage counterpart of probe archive {}",
                    primary.display()
                );
                write_coverage_diagnostic(hdir, &format!("{reason}\n"));
                return lost(crate::auto::lanes::LaneStatus::not_built(reason));
            };
            *source = coverage;
        }
    }
    // AUTO_EXTRA_SOURCES is not a Make prerequisite, so an old main_cov can look
    // up-to-date after the repair closure changes. Force this generated lane to
    // relink from the checkpointed recipe.
    for stale in [hdir.join("main_cov"), hdir.join("main_cov.exe")] {
        let _ = std::fs::remove_file(stale);
    }
    let runtime_libraries = COVERAGE_RUNTIME_LIBRARIES.join(" ");
    let build_output = crate::build::try_run_c_make_build_with_target_and_ldflags(
        work_dir,
        harness_id,
        &coverage_sources,
        &recipe.extra_includes,
        None,
        Some("cov"),
        recipe.standard.as_deref(),
        (!runtime_libraries.is_empty()).then_some(runtime_libraries.as_str()),
    );
    let bin = crate::auto::layout::harness_exe(hdir, "main_cov");
    if !build_output.status.success() || !bin.is_file() {
        let stdout = diagnostic_tail(&build_output.stdout);
        let stderr = diagnostic_tail(&build_output.stderr);
        write_coverage_diagnostic(
            hdir,
            &format!(
                "coverage harness build failed (status {}):\nstdout:\n{stdout}\nstderr:\n{stderr}\n",
                build_output.status,
            ),
        );
        return lost(crate::auto::lanes::LaneStatus::failed(
            "main_cov",
            &format!("{stderr}\n{stdout}"),
        ));
    }
    crate::auto::lanes::record(
        hdir,
        crate::auto::lanes::COVERAGE,
        crate::auto::lanes::LaneStatus::built(),
    );
    Ok(bin)
}

#[derive(Debug, Serialize)]
struct ExpertOracleMeasurement {
    source: PathBuf,
    built: bool,
    covered_lines: usize,
    total_covered_lines: usize,
    instrumented_lines: usize,
    overlap_with_generated: usize,
    expert_only_lines: usize,
    generated_only_lines: usize,
    diagnostic: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExpertOracleReport {
    schema_version: u32,
    harness_id: String,
    target: String,
    generated_covered_lines: usize,
    generated_total_covered_lines: usize,
    generated_instrumented_lines: usize,
    best_expert: Option<PathBuf>,
    expert_covered_lines: usize,
    expert_total_covered_lines: usize,
    common_instrumented_files: usize,
    overlap_lines: usize,
    expert_only_lines: usize,
    generated_only_lines: usize,
    generated_to_expert_ratio: Option<f64>,
    verdict: String,
    semantic_merge_enabled: bool,
    expert_only_sample: Vec<String>,
    measurements: Vec<ExpertOracleMeasurement>,
}

#[allow(clippy::too_many_arguments)]
fn run_expert_harness_oracle(
    hdir: &Path,
    harness_id: &str,
    recipe: &CoverageBuildRecipe,
    generated_covered: &[String],
    generated_instrumented: usize,
    generated_instrumented_files: &std::collections::BTreeSet<String>,
    llvm: &CoverageToolFinder,
) {
    let Some((source_path, target)) = read_harness_target(hdir) else {
        return;
    };
    let Some(root) = coverage_project_root_of(&source_path) else {
        return;
    };
    let expert_sources = explicit_expert_harnesses()
        .unwrap_or_else(|| crate::auto::discovery::existing_harness_sources(&root));
    if expert_sources.is_empty() {
        return;
    }
    let generated = generated_covered
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let queue = hdir
        .parent()
        .and_then(Path::parent)
        .map(|work| work.join("corpus").join(harness_id).join("queue"));
    let Some(queue) = queue.filter(|path| path.is_dir()) else {
        return;
    };
    let mut measurements = Vec::new();
    let mut best_lines = std::collections::BTreeSet::new();
    let mut best_generated = std::collections::BTreeSet::new();
    let mut best_total_covered = 0usize;
    let mut best_common_files = 0usize;
    let mut best_source = None;
    for (index, expert) in expert_sources
        .into_iter()
        .filter(|path| {
            std::fs::read_to_string(path)
                .map(|text| expert_source_mentions_target(&text, &target))
                .unwrap_or(false)
        })
        .take(4)
        .enumerate()
    {
        match build_and_replay_expert(hdir, &expert, index, recipe, &root, &queue, llvm) {
            Ok(expert_measurement) => {
                let total_covered = expert_measurement.covered.len();
                let mut common_files = expert_measurement
                    .instrumented_files
                    .intersection(generated_instrumented_files)
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>();
                // The repair closure is linked into both binaries, so generated
                // stubs can otherwise masquerade as comparable library code.
                // The oracle is about the project implementation, not bhf's
                // glue translation units.
                common_files.retain(|file| Path::new(file).starts_with(&root));
                // Prefer implementation translation units when both binaries
                // contain them. Header lines frequently belong to helper code
                // compiled into the expert harness itself (Expat's siphash.h),
                // not the library under test. Header-only C++ libraries have no
                // such common implementation file, so they retain header lines.
                let translation_units = common_files
                    .iter()
                    .filter(|file| is_native_translation_unit(file))
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>();
                if !translation_units.is_empty() {
                    common_files = translation_units;
                }
                let covered = expert_measurement
                    .covered
                    .into_iter()
                    .filter(|line| {
                        lcov_line_file(line).is_some_and(|file| common_files.contains(file))
                    })
                    .collect::<std::collections::BTreeSet<_>>();
                let comparable_generated = generated
                    .iter()
                    .filter(|line| {
                        lcov_line_file(line).is_some_and(|file| common_files.contains(file))
                    })
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>();
                let overlap = covered.intersection(&comparable_generated).count();
                let expert_only = covered.difference(&comparable_generated).count();
                let generated_only = comparable_generated.difference(&covered).count();
                measurements.push(ExpertOracleMeasurement {
                    source: expert.clone(),
                    built: true,
                    covered_lines: covered.len(),
                    total_covered_lines: total_covered,
                    instrumented_lines: expert_measurement.instrumented,
                    overlap_with_generated: overlap,
                    expert_only_lines: expert_only,
                    generated_only_lines: generated_only,
                    diagnostic: None,
                });
                if covered.len() > best_lines.len() {
                    best_lines = covered;
                    best_generated = comparable_generated;
                    best_total_covered = total_covered;
                    best_common_files = common_files.len();
                    best_source = Some(expert);
                }
            }
            Err(diagnostic) => measurements.push(ExpertOracleMeasurement {
                source: expert,
                built: false,
                covered_lines: 0,
                total_covered_lines: 0,
                instrumented_lines: 0,
                overlap_with_generated: 0,
                expert_only_lines: 0,
                generated_only_lines: generated.len(),
                diagnostic: Some(diagnostic),
            }),
        }
    }
    if best_source.is_none() {
        best_generated = generated.clone();
        best_common_files = generated_instrumented_files.len();
    }
    let overlap = best_lines.intersection(&best_generated).count();
    let expert_only = best_lines.difference(&best_generated).count();
    let generated_only = best_generated.difference(&best_lines).count();
    let ratio =
        (!best_lines.is_empty()).then(|| best_generated.len() as f64 / best_lines.len() as f64);
    let verdict = if best_source.is_none() {
        "expert_build_unavailable"
    } else if expert_only == 0 && generated_only > 0 {
        "generated_exceeds_expert"
    } else if expert_only == 0 {
        "expert_parity"
    } else {
        "expert_has_marginal_coverage"
    };
    let report = ExpertOracleReport {
        schema_version: 1,
        harness_id: harness_id.to_owned(),
        target,
        generated_covered_lines: best_generated.len(),
        generated_total_covered_lines: generated.len(),
        generated_instrumented_lines: generated_instrumented,
        best_expert: best_source,
        expert_covered_lines: best_lines.len(),
        expert_total_covered_lines: best_total_covered,
        common_instrumented_files: best_common_files,
        overlap_lines: overlap,
        expert_only_lines: expert_only,
        generated_only_lines: generated_only,
        generated_to_expert_ratio: ratio,
        verdict: verdict.to_owned(),
        semantic_merge_enabled: true,
        expert_only_sample: best_lines
            .difference(&best_generated)
            .take(64)
            .cloned()
            .collect(),
        measurements,
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
        let _ = crate::auto::report::atomic_write(&hdir.join(EXPERT_ORACLE_FILE), &bytes);
    }
}

/// A benchmark may name the exact expert harness to compare against. This
/// avoids picking an incidental upstream fuzzer and lets a pinned suite keep
/// its human baseline outside the source tree, where recipe mining cannot see
/// it. Multiple native harnesses use the platform path-list separator.
fn explicit_expert_harnesses() -> Option<Vec<PathBuf>> {
    let value = std::env::var_os(EXPERT_HARNESS_ENV)?;
    let paths = std::env::split_paths(&value)
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    Some(paths)
}

/// Language-independent expert oracle input. A benchmark that already knows
/// how to execute its maintained harness (Atheris, Jazzer, go-fuzz, a Ruby
/// driver, and so on) can provide the resulting `<source>:<line>` set instead
/// of forcing this module to understand every ecosystem's build runner.
///
/// The environment value may be one file for a single-target run, or a
/// directory containing `<harness-id>.txt`/`<harness-id>/covered-lines.txt` for
/// a multi-target sweep. The portable sidecar deliberately has precedence over
/// the native compiler oracle because it is an explicit benchmark input.
fn explicit_expert_coverage(harness_id: &str) -> Option<PathBuf> {
    let configured = PathBuf::from(std::env::var_os(EXPERT_COVERAGE_ENV)?);
    if configured.is_file() {
        return Some(configured);
    }
    if !configured.is_dir() {
        return None;
    }
    [
        configured.join(format!("{harness_id}.txt")),
        configured.join(harness_id).join("covered-lines.txt"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

fn covered_line_set(path: &Path) -> Option<std::collections::BTreeSet<String>> {
    let lines = std::fs::read_to_string(path)
        .ok()?
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.rsplit_once(':')
                .is_some_and(|(file, number)| !file.is_empty() && number.parse::<u64>().is_ok())
        })
        .map(ToOwned::to_owned)
        .collect::<std::collections::BTreeSet<_>>();
    (!lines.is_empty()).then_some(lines)
}

fn covered_line_files(
    lines: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    lines
        .iter()
        .filter_map(|line| lcov_line_file(line).map(ToOwned::to_owned))
        .collect()
}

fn run_external_expert_coverage_oracle(hdir: &Path, harness_id: &str, expert_path: &Path) {
    let Some(generated) = covered_line_set(&hdir.join("covered-lines.txt")) else {
        return;
    };
    let Some(expert) = covered_line_set(expert_path) else {
        return;
    };
    let generated_files = covered_line_files(&generated);
    let expert_files = covered_line_files(&expert);
    let mut common_files = generated_files
        .intersection(&expert_files)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if let Some((source_path, _)) = read_harness_target(hdir) {
        if let Some(root) = coverage_project_root_of(&source_path) {
            common_files.retain(|file| Path::new(file).starts_with(&root));
        }
    }
    let translation_units = common_files
        .iter()
        .filter(|file| is_native_translation_unit(file))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if !translation_units.is_empty() {
        common_files = translation_units;
    }
    // No common file means the coordinate systems are incompatible, not that
    // both harnesses covered zero lines. Refuse a false parity result.
    if common_files.is_empty() {
        return;
    }
    let comparable_generated = generated
        .iter()
        .filter(|line| lcov_line_file(line).is_some_and(|file| common_files.contains(file)))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let comparable_expert = expert
        .iter()
        .filter(|line| lcov_line_file(line).is_some_and(|file| common_files.contains(file)))
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if comparable_expert.is_empty() {
        return;
    }
    let overlap = comparable_expert
        .intersection(&comparable_generated)
        .count();
    let expert_only = comparable_expert.difference(&comparable_generated).count();
    let generated_only = comparable_generated.difference(&comparable_expert).count();
    let verdict = if expert_only == 0 && generated_only > 0 {
        "generated_exceeds_expert"
    } else if expert_only == 0 {
        "expert_parity"
    } else {
        "expert_has_marginal_coverage"
    };
    let generated_instrumented = std::fs::read(hdir.join("coverage-summary.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value.get("instrumented_lines")?.as_u64())
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0);
    let target = read_harness_target(hdir)
        .map(|(_, target)| target)
        .unwrap_or_default();
    let report = ExpertOracleReport {
        schema_version: 1,
        harness_id: harness_id.to_owned(),
        target,
        generated_covered_lines: comparable_generated.len(),
        generated_total_covered_lines: generated.len(),
        generated_instrumented_lines: generated_instrumented,
        best_expert: Some(expert_path.to_path_buf()),
        expert_covered_lines: comparable_expert.len(),
        expert_total_covered_lines: expert.len(),
        common_instrumented_files: common_files.len(),
        overlap_lines: overlap,
        expert_only_lines: expert_only,
        generated_only_lines: generated_only,
        generated_to_expert_ratio: Some(
            comparable_generated.len() as f64 / comparable_expert.len() as f64,
        ),
        verdict: verdict.to_owned(),
        semantic_merge_enabled: true,
        expert_only_sample: comparable_expert
            .difference(&comparable_generated)
            .take(64)
            .cloned()
            .collect(),
        measurements: vec![ExpertOracleMeasurement {
            source: expert_path.to_path_buf(),
            built: true,
            covered_lines: comparable_expert.len(),
            total_covered_lines: expert.len(),
            // A covered-only sidecar has no instrumentation denominator. Zero
            // means unknown here; it is never used as a 0% measurement.
            instrumented_lines: 0,
            overlap_with_generated: overlap,
            expert_only_lines: expert_only,
            generated_only_lines: generated_only,
            diagnostic: None,
        }],
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
        let _ = crate::auto::report::atomic_write(&hdir.join(EXPERT_ORACLE_FILE), &bytes);
    }
}

fn expert_source_mentions_target(source: &str, target: &str) -> bool {
    if source.contains(target) {
        return true;
    }
    let unqualified = target.split('(').next().unwrap_or(target).trim();
    let leaf = unqualified.rsplit("::").next().unwrap_or(unqualified);
    if leaf.is_empty() {
        return false;
    }
    let qualifier_leaf = unqualified
        .rsplit_once("::")
        .and_then(|(qualifier, _)| qualifier.rsplit("::").next());
    if qualifier_leaf.is_some_and(|class| !source.contains(class)) {
        return false;
    }
    source.match_indices(leaf).any(|(start, _)| {
        let before = source[..start].chars().next_back();
        let after = source[start + leaf.len()..].chars().next();
        let identifier_boundaries = !before
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            && !after.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        identifier_boundaries && source[start + leaf.len()..].trim_start().starts_with('(')
    })
}

fn read_harness_target(hdir: &Path) -> Option<(PathBuf, String)> {
    let bytes = std::fs::read(hdir.join("result.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some((
        PathBuf::from(value.get("source_path")?.as_str()?),
        value.get("name")?.as_str()?.to_owned(),
    ))
}

/// Find the compilation/comparison root for a coverage oracle.
///
/// Recipe mining intentionally stops at the nearest `testing`/`fuzzing`
/// directory. That is useful for finding examples, but it is too narrow for an
/// expert harness's include path: RE2's source lives in `<repo>/re2/parse.cc`
/// beside `<repo>/re2/testing`, while `#include "re2/regexp.h"` requires the
/// repository root itself. Prefer the enclosing VCS boundary and otherwise the
/// nearest build manifest; retain the recipe root as a final fallback for
/// source snapshots without either marker.
fn coverage_project_root_of(source_path: &Path) -> Option<PathBuf> {
    let mut current = source_path.parent()?;
    let mut nearest_manifest = None;
    for _ in 0..16 {
        if current.join(".git").exists() {
            return Some(current.to_path_buf());
        }
        if nearest_manifest.is_none()
            && [
                "CMakeLists.txt",
                "meson.build",
                "configure.ac",
                "configure.in",
                "Cargo.toml",
                "go.mod",
                "pyproject.toml",
            ]
            .iter()
            .any(|marker| current.join(marker).is_file())
        {
            nearest_manifest = Some(current.to_path_buf());
        }
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
    }
    nearest_manifest.or_else(|| crate::auto::recipe_mining::project_root_of(source_path))
}

/// Include roots from the exact generated C/C++ build context. The compact
/// coverage recipe persists repair inputs, while compile-database and inferred
/// include paths live in the generated Makefile. Expert harnesses must see both
/// or a transitive header tree (RE2's sibling Abseil checkout) can compile in
/// the generated lane and fail only in the comparison lane.
fn harness_context_include_dirs(hdir: &Path) -> Vec<PathBuf> {
    let Ok(makefile) = std::fs::read_to_string(hdir.join("Makefile")) else {
        return Vec::new();
    };
    let mut flags = Vec::new();
    for line in makefile.lines() {
        let value = line
            .strip_prefix("INCLUDES = ")
            .or_else(|| line.strip_prefix("COMPILE_DB_FLAGS = "));
        if let Some(value) = value {
            flags.extend(crate::generate_harness::split_compile_command(value));
        }
    }
    crate::generate_harness::include_dirs_from_compile_flags(&flags)
}

/// Project translation units compiled directly by the generated coverage
/// recipe. These are distinct from repair-time `extra_sources`: build-context
/// inference can put a whole source closure straight into the Makefile (Snappy
/// needs snappy-sinksource.cc and snappy-stubs-internal.cc beside snappy.cc).
/// The expert oracle must compile that same closure or it is measuring a build
/// failure rather than a harness-semantic difference.
fn harness_context_sources(hdir: &Path, project_root: &Path) -> Vec<PathBuf> {
    let Ok(makefile) = std::fs::read_to_string(hdir.join("Makefile")) else {
        return Vec::new();
    };
    let mut sources = Vec::new();
    for line in makefile.lines().filter(|line| line.starts_with('\t')) {
        for token in crate::generate_harness::split_compile_command(line.trim()) {
            let path = PathBuf::from(&token);
            let native_source = path
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|extension| matches!(extension, "c" | "cc" | "cpp" | "cxx"));
            if native_source
                && path.is_absolute()
                && path.is_file()
                && path.starts_with(project_root)
                && !sources.contains(&path)
            {
                sources.push(path);
            }
        }
    }
    sources
}

#[allow(clippy::too_many_arguments)]
fn build_and_replay_expert(
    hdir: &Path,
    expert: &Path,
    index: usize,
    recipe: &CoverageBuildRecipe,
    project_root: &Path,
    queue: &Path,
    llvm: &CoverageToolFinder,
) -> Result<LcovMeasurement, String> {
    let extension = expert
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let cpp = matches!(extension, "cc" | "cpp" | "cxx");
    if !cpp && extension != "c" {
        return Err("expert oracle currently compiles native C/C++ harnesses".to_owned());
    }
    let source =
        std::fs::read_to_string(expert).map_err(|error| format!("read expert source: {error}"))?;
    let oracle_dir = hdir.join(format!("expert_oracle_{index}"));
    let _ = std::fs::remove_dir_all(&oracle_dir);
    std::fs::create_dir_all(&oracle_dir)
        .map_err(|error| format!("create expert oracle directory: {error}"))?;
    let driver = oracle_dir.join(if cpp { "driver.cc" } else { "driver.c" });
    let driver_source = if cpp {
        expert_driver_source(true)
    } else {
        expert_driver_source(false)
    };
    std::fs::write(&driver, driver_source)
        .map_err(|error| format!("write expert driver: {error}"))?;
    let binary = oracle_dir.join("expert_cov");
    let compiler = if cpp { "clang++" } else { "clang" };
    let tools = llvm.of(compiler)?;
    let mut command = Command::new(compiler);
    command.args([
        "-O0",
        "-g",
        "-fprofile-instr-generate",
        "-fcoverage-mapping",
        "-Wno-error",
    ]);
    if let Some(standard) = recipe.standard.as_deref() {
        command.arg(format!("-std={standard}"));
    }
    if cpp {
        for flag in crate::build::detect_cpp_stdlib_include_flags_for(compiler, &[]) {
            command.arg(flag);
        }
        if let Some(search_path) = crate::build::detect_libstdcxx_search_path() {
            command.arg(format!("-L{search_path}"));
        }
    }
    for definition in required_expert_definitions(&source) {
        command.arg(definition);
    }
    let mut includes = vec![project_root.to_path_buf()];
    if let Some(parent) = expert.parent() {
        includes.push(parent.to_path_buf());
    }
    let probe = build_probe::probe_dir(project_root);
    let coverage_probe = probe.with_file_name(".bhf-build-cov");
    for conventional in [
        project_root.join("include"),
        project_root.join("lib"),
        project_root.join("src"),
        probe.join("include"),
        coverage_probe.join("include"),
        probe,
        coverage_probe,
        project_root.join(".bhf-build"),
        project_root.join(".bhf-build-cov"),
        project_root.join(".bhf-build/include"),
        project_root.join(".bhf-build-cov/include"),
    ] {
        if conventional.is_dir() {
            includes.push(conventional);
        }
    }
    includes.extend(recipe.extra_includes.iter().cloned());
    includes.extend(harness_context_include_dirs(hdir));
    let mut seen_includes = std::collections::HashSet::new();
    includes.retain(|include| seen_includes.insert(include.clone()));
    for include in includes {
        command.arg("-I").arg(include);
    }
    command.arg(expert).arg(&driver);
    for support in expert_support_sources(expert) {
        command.arg(support);
    }
    // Without a probe archive, the generated Makefile compiles the selected
    // target translation unit directly. The expert build must do the same;
    // `recipe.extra_sources` contains only repaired/additional closure sources,
    // not that primary file (TinyXML2 otherwise fails with undefined methods).
    let primary_target_source = (!recipe
        .extra_sources
        .iter()
        .any(|source| build_probe::is_probe_static_library(source)))
    .then(|| read_harness_target(hdir).map(|(source, _)| source))
    .flatten();
    if let Some(target_source) = primary_target_source.as_ref() {
        if target_source.is_file()
            && target_source != expert
            && target_source
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|extension| matches!(extension, "c" | "cc" | "cpp" | "cxx"))
        {
            command.arg(target_source);
        }
    }
    for source in harness_context_sources(hdir, project_root) {
        if source != expert
            && primary_target_source.as_ref() != Some(&source)
            && !recipe.extra_sources.contains(&source)
        {
            command.arg(source);
        }
    }
    let archives = take_coverage_archives(&recipe.extra_sources);
    for source in &recipe.extra_sources {
        let source = if build_probe::is_probe_static_library(source) {
            build_probe::coverage_variant_for_probe_archive(source)
                .ok_or_else(|| format!("no coverage variant for {}", source.display()))?
        } else {
            source.clone()
        };
        command.arg(source);
    }
    command
        .args(COVERAGE_RUNTIME_LIBRARIES)
        .arg("-o")
        .arg(&binary);
    let output = crate::command_output::output_with_timeout(&mut command, Duration::from_secs(300))
        .map_err(|error| format!("run expert compiler: {error}"))?;
    drop(archives);
    if !output.status.success() || !binary.is_file() {
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "expert build failed: {}",
            diagnostic.chars().take(2000).collect::<String>()
        ));
    }
    replay_expert_coverage(hdir, &oracle_dir, &binary, queue, &tools)
}

fn expert_driver_source(cpp: bool) -> String {
    let linkage = if cpp { "extern \"C\" " } else { "" };
    format!(
        "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n\
         {linkage}int LLVMFuzzerTestOneInput(const uint8_t *, size_t);\n\
         int main(int argc, char **argv) {{\n\
           if (argc < 2) return 0; FILE *f = fopen(argv[1], \"rb\"); if (!f) return 1;\n\
           if (fseek(f, 0, SEEK_END)) return 1; long n = ftell(f); rewind(f);\n\
           if (n < 0) return 1; uint8_t *p = (uint8_t *)malloc((size_t)n + 1); if (!p) return 1;\n\
           size_t got = fread(p, 1, (size_t)n, f); fclose(f); p[got] = 0;\n\
           int rc = LLVMFuzzerTestOneInput(p, got); free(p); return rc;\n\
         }}\n"
    )
}

fn required_expert_definitions(source: &str) -> Vec<String> {
    let lines = source.lines().collect::<Vec<_>>();
    let mut definitions = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        let Some(name) = trimmed.strip_prefix("ifndef ").map(str::trim) else {
            continue;
        };
        if !lines.iter().skip(index + 1).take(4).any(|next| {
            next.trim_start()
                .strip_prefix('#')
                .is_some_and(|directive| directive.trim_start().starts_with("error"))
        }) || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            continue;
        }
        let value = if name.to_ascii_uppercase().contains("ENCODING") {
            "UTF-8"
        } else {
            "1"
        };
        definitions.push(format!("-D{name}={value}"));
    }
    definitions
}

fn expert_support_sources(expert: &Path) -> Vec<PathBuf> {
    let Some(parent) = expert.parent() else {
        return Vec::new();
    };
    let mut sources = std::fs::read_dir(parent)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path != expert)
                .filter(|path| {
                    !path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.to_ascii_lowercase().contains("fuzz"))
                })
                .filter(|path| {
                    path.extension()
                        .and_then(|value| value.to_str())
                        .is_some_and(|extension| matches!(extension, "c" | "cc" | "cpp" | "cxx"))
                })
                .filter(|path| {
                    std::fs::read_to_string(path)
                        .map(|text| {
                            !text.contains("LLVMFuzzerTestOneInput")
                                && !text.contains("int main(")
                                && !text.contains("int\nmain(")
                        })
                        .unwrap_or(false)
                })
                .take(32)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    sources.sort();
    sources
}

fn replay_expert_coverage(
    hdir: &Path,
    oracle_dir: &Path,
    binary: &Path,
    queue: &Path,
    tools: &CoverageTools,
) -> Result<LcovMeasurement, String> {
    let input_dir = oracle_dir.join("inputs");
    let profile_dir = oracle_dir.join("profraw");
    std::fs::create_dir_all(&input_dir).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(&profile_dir).map_err(|error| error.to_string())?;
    let control_len = sequence_control_len(hdir);
    let inputs = std::fs::read_dir(queue)
        .map_err(|error| format!("read corpus queue: {error}"))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .take(MAX_INPUTS)
        .collect::<Vec<_>>();
    let deadline = Instant::now() + REPLAY_BUDGET;
    let mut replayed = 0usize;
    for (index, input) in inputs.iter().enumerate() {
        if Instant::now() >= deadline {
            break;
        }
        let mut bytes = std::fs::read(input).map_err(|error| error.to_string())?;
        if control_len > 0 && bytes.len() >= control_len {
            bytes.truncate(bytes.len() - control_len);
        }
        let normalized = input_dir.join(format!("input-{index}"));
        std::fs::write(&normalized, bytes).map_err(|error| error.to_string())?;
        let (_, cut_off) = crate::command_output::bounded_replay_output(
            replay_command(binary).arg(&normalized).env(
                "LLVM_PROFILE_FILE",
                profile_dir.join(format!("expert-{index}.profraw")),
            ),
            Duration::from_secs(15),
        )
        .map_err(|error| format!("replay expert harness: {error}"))?;
        match cut_off {
            None => {}
            Some(CutOff::Time) => {
                return Err("expert harness timed out during corpus replay".to_owned())
            }
            Some(CutOff::Memory) => {
                return Err("expert harness ran out of memory during corpus replay".to_owned())
            }
        }
        replayed += 1;
    }
    if replayed == 0 {
        return Err("no corpus inputs replayed through expert harness".to_owned());
    }
    let raws = std::fs::read_dir(&profile_dir)
        .map_err(|error| error.to_string())?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|value| value == "profraw"))
        .collect::<Vec<_>>();
    if raws.is_empty() {
        return Err("expert replay produced no profiles".to_owned());
    }
    let merged = oracle_dir.join("expert.profdata");
    let merge = crate::command_output::output_with_timeout(
        Command::new(&tools.profdata)
            .arg("merge")
            .arg("-sparse")
            .args(&raws)
            .arg("-o")
            .arg(&merged),
        Duration::from_secs(300),
    )
    .map_err(|error| error.to_string())?;
    if !merge.status.success() {
        return Err("failed to merge expert coverage profiles".to_owned());
    }
    let export = crate::command_output::output_with_timeout(
        Command::new(&tools.cov)
            .args(["export", "--format=lcov"])
            .arg(format!("-instr-profile={}", merged.display()))
            .arg(binary),
        Duration::from_secs(300),
    )
    .map_err(|error| error.to_string())?;
    if !export.status.success() {
        return Err("failed to export expert coverage".to_owned());
    }
    Ok(parse_lcov_project(
        &String::from_utf8_lossy(&export.stdout),
        hdir,
    ))
}

fn sequence_control_len(hdir: &Path) -> usize {
    std::fs::read(hdir.join("sequence-layout.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value.get("control_len")?.as_u64())
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0)
}

/// Coverage is a best-effort post-pass. Bound every replay so a target that hangs
/// after consuming its input cannot hold the complete auto campaign open.
fn replay_command(bin: &Path) -> Command {
    crate::command_output::killed_after(bin, 10)
}

/// Parse an LCOV export into the covered `<file>:<line>` set plus the number of
/// lines INSTRUMENTED — every `DA:` record, hit or not.
///
/// LCOV: `SF:<file>` opens a file section, `DA:<line>,<count>` is a line record.
///
/// Without the second number a coverage figure has no denominator: "1,400 lines"
/// is uninterpretable without knowing whether the target has 2,000 or 200,000.
/// The zero-hit records that carry it are exactly the ones the covered set
/// drops, so they are counted here, at the only place that sees them.
#[derive(Debug)]
struct LcovMeasurement {
    covered: Vec<String>,
    instrumented: usize,
    instrumented_files: std::collections::BTreeSet<String>,
}

#[cfg(test)]
fn parse_lcov(lcov: &str) -> (Vec<String>, usize) {
    let measurement = parse_lcov_kept(lcov, &|_| true);
    (measurement.covered, measurement.instrumented)
}

/// Whether `file` is bhf's own code in a harness binary, not the project's:
/// anything under the work dir's `harnesses/` (the generated `main.c`, its
/// repairs and stubs) and bhf's C runtime (`c_runtime/bhf_*`, staged in the
/// user cache or a checkout). Counting it put `bhf_decode.h` and the harness's
/// `main.c` beside the target's lines.
fn is_bhf_scaffolding(file: &str, harnesses: &Path) -> bool {
    let path = Path::new(file);
    if path.starts_with(harnesses) {
        return true;
    }
    let runtime_file = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("bhf_"));
    runtime_file
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|dir| dir == "c_runtime")
}

/// [`parse_lcov_detailed`] over the project's own lines: without the harness
/// scaffolding of `hdir`'s work dir ([`is_bhf_scaffolding`]).
fn parse_lcov_project(lcov: &str, hdir: &Path) -> LcovMeasurement {
    let harnesses = hdir.parent().unwrap_or(hdir);
    parse_lcov_kept(lcov, &|file| !is_bhf_scaffolding(file, harnesses))
}

fn parse_lcov_kept(lcov: &str, keep: &dyn Fn(&str) -> bool) -> LcovMeasurement {
    let mut out = Vec::new();
    let mut instrumented = 0usize;
    let mut instrumented_files = std::collections::BTreeSet::new();
    let mut file = String::new();
    for line in lcov.lines() {
        if line.contains("[bhf: subprocess output truncated]") {
            file.clear();
        } else if let Some(rest) = line.strip_prefix("SF:") {
            file = rest.trim().to_owned();
            if !keep(&file) {
                file.clear();
            }
        } else if let Some(rest) = line.strip_prefix("DA:") {
            let mut parts = rest.split(',');
            let (Some(line_no), Some(count)) = (parts.next(), parts.next()) else {
                continue;
            };
            if file.is_empty() {
                continue;
            }
            instrumented += 1;
            instrumented_files.insert(file.clone());
            let hit = count.trim().parse::<u64>().unwrap_or(0);
            if hit > 0 {
                out.push(format!("{file}:{}", line_no.trim()));
            }
        }
    }
    LcovMeasurement {
        covered: out,
        instrumented,
        instrumented_files,
    }
}

/// What [`write_coverage_report`] reads besides the export.
struct ReportInputs<'a> {
    work_dir: &'a Path,
    hdir: &'a Path,
    harness_id: &'a str,
    source_root: Option<&'a Path>,
    cov: &'a Path,
    profile: &'a Path,
    binary: &'a Path,
}

/// One function of the per-function table (#308).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FunctionCoverage {
    function: String,
    file: String,
    line: u64,
    /// How many times it was entered, over the replayed corpus; `None` for
    /// an Ada harness, whose edges say only whether it was.
    calls: Option<u64>,
    /// Its instrumented lines the corpus executed, and all of them: the
    /// lines from its first to the next function's in the file.
    lines_covered: usize,
    lines_instrumented: usize,
}

/// The files of `lcov` that the report keeps: the project's own, under
/// `source_root` when there is one.
fn report_files(lcov: &str, hdir: &Path, source_root: Option<&Path>) -> Vec<String> {
    let harnesses = hdir.parent().unwrap_or(hdir);
    let root = source_root.and_then(|root| root.canonicalize().ok());
    let mut files: Vec<String> = lcov
        .lines()
        .filter_map(|line| line.strip_prefix("SF:"))
        .map(|file| file.trim().to_owned())
        .filter(|file| !is_bhf_scaffolding(file, harnesses))
        .filter(|file| {
            root.as_ref().is_none_or(|root| {
                Path::new(file)
                    .canonicalize()
                    .is_ok_and(|path| path.starts_with(root))
            })
        })
        .collect();
    files.sort();
    files.dedup();
    files
}

/// The records of `lcov` for `files`, each from its `SF:` to its
/// `end_of_record`.
fn lcov_for_files(lcov: &str, files: &[String]) -> String {
    let mut out = String::new();
    let mut keep = false;
    for line in lcov.lines() {
        if line == "TN:" || line.starts_with("TN:") {
            continue;
        }
        if let Some(file) = line.strip_prefix("SF:") {
            keep = files.iter().any(|kept| kept == file.trim());
        }
        if keep {
            out.push_str(line);
            out.push('\n');
        }
        if line == "end_of_record" {
            keep = false;
        }
    }
    out
}

/// The per-function table of `lcov`'s `FN`, `FNDA` and `DA` records.
fn function_table(lcov: &str) -> Vec<FunctionCoverage> {
    let mut table = Vec::new();
    let mut file = String::new();
    let mut starts: Vec<(u64, String)> = Vec::new();
    let mut calls: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut lines: Vec<(u64, u64)> = Vec::new();
    let mut flush = |file: &str,
                     starts: &mut Vec<(u64, String)>,
                     calls: &mut std::collections::HashMap<String, u64>,
                     lines: &mut Vec<(u64, u64)>| {
        starts.sort();
        for (index, (start, name)) in starts.iter().enumerate() {
            let end = starts.get(index + 1).map_or(u64::MAX, |(next, _)| *next);
            let span: Vec<&(u64, u64)> = lines
                .iter()
                .filter(|(line, _)| (*start..end).contains(line))
                .collect();
            table.push(FunctionCoverage {
                function: name.clone(),
                file: file.to_owned(),
                line: *start,
                calls: Some(calls.get(name).copied().unwrap_or(0)),
                lines_covered: span.iter().filter(|(_, hits)| *hits > 0).count(),
                lines_instrumented: span.len(),
            });
        }
        starts.clear();
        calls.clear();
        lines.clear();
    };
    for line in lcov.lines() {
        if let Some(rest) = line.strip_prefix("SF:") {
            file = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("FN:") {
            if let Some((start, name)) = rest.split_once(',') {
                if let Ok(start) = start.trim().parse() {
                    starts.push((start, name.trim().to_owned()));
                }
            }
        } else if let Some(rest) = line.strip_prefix("FNDA:") {
            if let Some((count, name)) = rest.split_once(',') {
                let count = count.trim().parse().unwrap_or(0);
                *calls.entry(name.trim().to_owned()).or_default() += count;
            }
        } else if let Some(rest) = line.strip_prefix("DA:") {
            let mut parts = rest.split(',');
            if let (Some(Ok(number)), Some(hits)) =
                (parts.next().map(|n| n.trim().parse()), parts.next())
            {
                lines.push((number, hits.trim().parse().unwrap_or(0)));
            }
        } else if line == "end_of_record" {
            flush(&file, &mut starts, &mut calls, &mut lines);
        }
    }
    table
}

/// Replay an Ada harness's corpus and write its coverage (#310): the
/// project's executed lines to `covered-lines.txt` and `coverage-summary.json`,
/// as the C/C++ replay does, and `results/coverage/<harness>/` with
/// `lcov.info`, `functions.json` and `functions.txt`, per subprogram. Returns
/// the covered and instrumented line counts.
fn replay_ada(
    work_dir: &Path,
    target: &Target,
    source_root: Option<&Path>,
    bounds: &ReplayBounds,
) -> Option<(usize, usize)> {
    let Target {
        harness_id,
        dir: hdir,
        ..
    } = target;
    if !hdir.join("main.adb").is_file() || hdir.join("covered-lines.txt").is_file() {
        return None;
    }
    let bin = crate::fuzz::find_harness_executable(
        work_dir,
        harness_id,
        crate::fuzz::FuzzEngine::Builtin,
    )
    .ok()?;
    let mut inputs = target.inputs();
    inputs.truncate(MAX_INPUTS);
    if inputs.is_empty() {
        return None;
    }
    // Every instrumented edge: the return address of each call to the
    // trace-pc callback, as offsets from the image's start.
    let instrumented = trace_pc_sites(&bin);
    if instrumented.is_empty() {
        return None;
    }
    let pcs = hdir.join("cov_pcs.txt");
    let _ = std::fs::remove_file(&pcs);
    let deadline = Instant::now() + REPLAY_BUDGET;
    for input in inputs {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(stdin) = std::fs::File::open(&input) else {
            continue;
        };
        let mut command = Command::new(&bin);
        crate::command_output::run_target_beside_binary(&mut command, &bin);
        // One input per process, from stdin (the harness's raw mode). A
        // crash or a run cut off still leaves the edges it reached.
        let ran = crate::command_output::bounded_replay_output(
            command
                .env("BHF_COV_PCS", &pcs)
                .env_remove("BHF_FRAMED")
                .env_remove("BHF_COV_SHM")
                .stdin(stdin),
            Duration::from_secs(15),
        );
        if let Ok((_, Some(cut_off))) = ran {
            bounds.note_cut_off(MEASURES, harness_id, cut_off);
        }
    }
    let hit: std::collections::BTreeSet<u64> = std::fs::read_to_string(&pcs)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| u64::from_str_radix(line.trim(), 16).ok())
        .collect();
    let _ = std::fs::remove_file(&pcs);

    // Place each edge on an original line of a project file.
    let maps = corpus::SourceLineMaps::load(&work_dir.join("src_instrumented"));
    let root = source_root.and_then(|root| root.canonicalize().ok());
    let in_root = |file: &str| {
        root.as_ref().is_none_or(|root| {
            Path::new(file)
                .canonicalize()
                .is_ok_and(|path| path.starts_with(root))
        })
    };
    let places = symbolize(&bin, &instrumented);
    // (subprogram, file) -> (line -> reached)
    let mut subprograms: std::collections::BTreeMap<
        (String, String),
        std::collections::BTreeMap<u64, bool>,
    > = std::collections::BTreeMap::new();
    for pc in &instrumented {
        let Some((function, file, line)) = places.get(pc) else {
            continue;
        };
        let (file, line) = match u32::try_from(*line)
            .ok()
            .and_then(|line| maps.resolve(file, line))
        {
            Some(resolved) => (resolved.source_path, u64::from(resolved.original_line)),
            None => (file.clone(), *line),
        };
        if !in_root(&file) {
            continue;
        }
        let reached = hit.contains(pc);
        let lines = subprograms
            .entry((ada_subprogram_name(function), file))
            .or_default();
        let entry = lines.entry(line).or_insert(false);
        *entry |= reached;
    }
    if subprograms.is_empty() {
        return None;
    }
    let mut table: Vec<FunctionCoverage> = subprograms
        .iter()
        .map(|((function, file), lines)| FunctionCoverage {
            function: function.clone(),
            file: file.clone(),
            line: lines.keys().next().copied().unwrap_or(0),
            calls: None,
            lines_covered: lines.values().filter(|reached| **reached).count(),
            lines_instrumented: lines.len(),
        })
        .collect();
    table.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));

    // The lines, once each over the file's subprograms.
    let mut files: std::collections::BTreeMap<&str, std::collections::BTreeMap<u64, bool>> =
        std::collections::BTreeMap::new();
    for ((_, file), lines) in &subprograms {
        let merged = files.entry(file.as_str()).or_default();
        for (line, reached) in lines {
            *merged.entry(*line).or_insert(false) |= reached;
        }
    }
    let mut lcov = String::new();
    let mut covered = Vec::new();
    let mut instrumented_lines = 0usize;
    for (file, lines) in &files {
        lcov.push_str(&format!("SF:{file}\n"));
        for function in table.iter().filter(|f| f.file == *file) {
            lcov.push_str(&format!("FN:{},{}\n", function.line, function.function));
            lcov.push_str(&format!(
                "FNDA:{},{}\n",
                u64::from(function.lines_covered > 0),
                function.function
            ));
        }
        for (line, reached) in lines {
            lcov.push_str(&format!("DA:{line},{}\n", u64::from(*reached)));
            if *reached {
                covered.push(format!("{file}:{line}"));
            }
        }
        lcov.push_str(&format!(
            "LF:{}\nLH:{}\nend_of_record\n",
            lines.len(),
            lines.values().filter(|reached| **reached).count()
        ));
        instrumented_lines += lines.len();
    }
    let dir = corpus::layout::results_dir(work_dir)
        .join("coverage")
        .join(harness_id);
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(dir.join("lcov.info"), &lcov);
        if let Ok(json) = serde_json::to_string_pretty(&table) {
            let _ = std::fs::write(dir.join("functions.json"), json + "\n");
        }
        let _ = std::fs::write(dir.join("functions.txt"), render_subprograms(&table));
    }
    let _ = std::fs::write(
        hdir.join("coverage-summary.json"),
        format!(
            "{{\n  \"harness_id\": \"{harness_id}\",\n  \"covered_lines\": {},\n  \
             \"instrumented_lines\": {instrumented_lines}\n}}\n",
            covered.len()
        ),
    );
    let _ = std::fs::write(hdir.join("covered-lines.txt"), covered.join("\n"));
    Some((covered.len(), instrumented_lines))
}

/// The return address of each call to `__sanitizer_cov_trace_pc` in `binary`,
/// as an offset from its image's start: every edge GNAT's trace-pc
/// instrumentation planted (#310).
fn trace_pc_sites(binary: &Path) -> Vec<u64> {
    let Some(objdump) = llvm_tools::find("llvm-objdump").or_else(|| which::which("objdump").ok())
    else {
        return Vec::new();
    };
    let Ok(output) = crate::command_output::output_with_timeout(
        Command::new(objdump)
            .args(["-d", "--no-show-raw-insn"])
            .arg(binary),
        Duration::from_secs(300),
    ) else {
        return Vec::new();
    };
    trace_pc_sites_in(&String::from_utf8_lossy(&output.stdout), link_base(binary))
}

/// [`trace_pc_sites`] of an `objdump -d` listing, its addresses less `base`.
fn trace_pc_sites_in(text: &str, base: u64) -> Vec<u64> {
    let mut sites = Vec::new();
    let mut after_call = false;
    for line in text.lines() {
        // `  4011d6:\tcall   401090 <__sanitizer_cov_trace_pc>`
        let Some((address, rest)) = line.trim_start().split_once(':') else {
            continue;
        };
        let Ok(address) = u64::from_str_radix(address.trim(), 16) else {
            continue;
        };
        if std::mem::take(&mut after_call) {
            sites.push(address.saturating_sub(base));
        }
        after_call = rest.contains("<__sanitizer_cov_trace_pc>");
    }
    sites.sort_unstable();
    sites.dedup();
    sites
}

/// An Ada subprogram's name from its GNAT symbol: `checks__classify` is
/// `checks.classify`; an overload's `__2` suffix stays.
fn ada_subprogram_name(symbol: &str) -> String {
    symbol.replace("__", ".")
}

/// `functions.txt` of an Ada harness: one row per subprogram.
fn render_subprograms(table: &[FunctionCoverage]) -> String {
    let width = table
        .iter()
        .map(|f| f.function.len())
        .max()
        .unwrap_or(0)
        .max("Subprogram".len());
    let mut out = format!(
        "{:<width$}  {:>7}  {:>7}  {:>7}  File:Line\n",
        "Subprogram", "Lines", "Covered", "Cover"
    );
    for function in table {
        let cover = if function.lines_instrumented == 0 {
            0.0
        } else {
            100.0 * function.lines_covered as f64 / function.lines_instrumented as f64
        };
        out.push_str(&format!(
            "{:<width$}  {:>7}  {:>7}  {:>6.1}%  {}:{}\n",
            function.function,
            function.lines_instrumented,
            function.lines_covered,
            cover,
            function.file,
            function.line
        ));
    }
    out
}

/// A comparison the corpus reached and never passed (#309): one direction
/// of the branch at its line ran, another never did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ComparisonBlocker {
    file: String,
    line: u64,
    function: String,
    /// The comparisons recorded there (`int`, `memcmp`, `strcmp`, ...).
    kinds: Vec<String>,
    /// The operand the branch wants, hex: the constant side.
    wants: String,
    /// Some of the values it got instead, hex.
    saw: Vec<String>,
    /// How many distinct comparisons were recorded there.
    records: usize,
    /// The branch's directions taken and never taken, as llvm-cov counts
    /// them.
    branches_taken: usize,
    branches_not_taken: usize,
}

/// One comparison record of `cmplog.jsonl`, its sites as offsets in the
/// fuzzed binary: where the comparison ran and its caller.
#[derive(Debug, Clone)]
struct CmplogSite {
    kind: String,
    sites: [u64; 2],
    a: String,
    b: String,
}

/// The comparison records the harness's passes kept (`cmplog.jsonl`).
fn read_cmplog_sites(hdir: &Path) -> Vec<CmplogSite> {
    let Ok(text) = std::fs::read_to_string(hdir.join("cmplog.jsonl")) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|record| record["e"] == "cmplog")
        .filter_map(|record| {
            let (site, caller) = record["s"].as_str()?.split_once('.')?;
            Some(CmplogSite {
                kind: record["k"].as_str().unwrap_or_default().to_owned(),
                sites: [
                    u64::from_str_radix(site, 16).ok()?,
                    u64::from_str_radix(caller, 16).ok()?,
                ],
                a: record["a"].as_str().unwrap_or_default().to_owned(),
                b: record["b"].as_str().unwrap_or_default().to_owned(),
            })
        })
        .collect()
}

/// Where a code address is: its function, and the file and the line.
type Places = std::collections::HashMap<u64, (String, String, u64)>;

/// Where each address of `binary` is. Addresses are offsets from the image's
/// start, as the driver records them; each is looked up a byte back, inside the
/// call or compare whose return address it is. A symbolizer that does not get
/// to the end of them places none: a report of a part of the lines would pass
/// for one of all of them.
fn symbolize(binary: &Path, addresses: &[u64]) -> Places {
    let Some(mut command) = symbolizer_command(binary) else {
        return Places::new();
    };
    match symbolizer_answers(&mut command, link_base(binary), addresses) {
        Ok(answers) => places_in(&answers, addresses),
        Err(why) => {
            bhfeprintln!(
                "bhf auto: {} did not place the code of {} on its source lines ({why}); the \
                 coverage report is without what needs them",
                command.get_program().to_string_lossy(),
                binary.display()
            );
            Places::new()
        }
    }
}

/// `llvm-symbolizer`, else binutils' `addr2line`, for the addresses of
/// `binary` it reads from stdin: both print a function line and a
/// `FILE:LINE[:COLUMN]` line for each. Neither may ask a debuginfod server
/// (`DEBUGINFOD_URLS`, set on stock Ubuntu) for the debug info of every library.
fn symbolizer_command(binary: &Path) -> Option<Command> {
    let mut command = if let Some(symbolizer) = llvm_tools::find("llvm-symbolizer") {
        let mut command = Command::new(symbolizer);
        command.arg(format!("--obj={}", binary.display())).args([
            "--functions=linkage",
            "--no-inlines",
            "--output-style=GNU",
        ]);
        command
    } else if which::which("addr2line").is_ok() {
        let mut command = Command::new("addr2line");
        command.arg("-f").arg("-e").arg(binary);
        command
    } else {
        return None;
    };
    command.env("DEBUGINFOD_URLS", "");
    Some(command)
}

/// What the symbolizer says about all of `addresses`, or why it did not.
fn symbolizer_answers(
    symbolizer: &mut Command,
    base: u64,
    addresses: &[u64],
) -> Result<String, String> {
    /// More than a mangled name and a path take on average.
    const MAX_ANSWER_BYTES: usize = 1024;
    let questions: String = addresses
        .iter()
        .map(|address| format!("{:#x}\n", (base + address).saturating_sub(1)))
        .collect();
    let answers = crate::command_output::answers_with_timeout(
        symbolizer,
        questions.into_bytes(),
        Duration::from_secs(300),
        addresses.len().saturating_mul(MAX_ANSWER_BYTES),
    )
    .map_err(|error| error.to_string())?;
    if answers.timed_out {
        return Err("it took too long".to_owned());
    }
    if answers.stdout_truncated {
        return Err("it wrote too much".to_owned());
    }
    Ok(String::from_utf8_lossy(&answers.output.stdout).into_owned())
}

/// The places in a symbolizer's `answers`. Two lines per address: the function,
/// then `FILE:LINE`, with ` (discriminator N)` after it sometimes; `??:0` or
/// `??:?` when unknown.
fn places_in(answers: &str, addresses: &[u64]) -> Places {
    let mut places = Places::new();
    let mut lines = answers.lines();
    for address in addresses {
        let (Some(function), Some(location)) = (lines.next(), lines.next()) else {
            break;
        };
        let location = location.split(" (").next().unwrap_or(location);
        let Some((file, line)) = location.rsplit_once(':') else {
            continue;
        };
        if let Ok(line) = line.parse::<u64>() {
            if line > 0 && file != "??" {
                places.insert(*address, (function.to_owned(), file.to_owned(), line));
            }
        }
    }
    places
}

/// The link-time address of `binary`'s image start (`__executable_start`):
/// 0 for a position-independent executable.
fn link_base(binary: &Path) -> u64 {
    let Some(nm) = llvm_tools::find("llvm-nm").or_else(|| which::which("nm").ok()) else {
        return 0;
    };
    Command::new(nm)
        .arg(binary)
        .output()
        .ok()
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find(|line| line.ends_with(" __executable_start"))
                .and_then(|line| line.split_whitespace().next())
                .and_then(|address| u64::from_str_radix(address, 16).ok())
        })
        .unwrap_or(0)
}

/// The comparisons of `cmplog` at a line of `files` whose branch `lcov`
/// shows taken one way and never the other (#309).
fn comparison_blockers(
    lcov: &str,
    cmplog: &[CmplogSite],
    binary: &Path,
    files: &[String],
) -> Vec<ComparisonBlocker> {
    use std::collections::BTreeMap;
    // (file, line) -> (directions taken, directions never taken), for lines
    // whose branch ran at all.
    let mut branches: BTreeMap<(String, u64), (usize, usize)> = BTreeMap::new();
    let mut file = String::new();
    for line in lcov.lines() {
        if let Some(rest) = line.strip_prefix("SF:") {
            file = rest.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("BRDA:") {
            let fields: Vec<&str> = rest.split(',').collect();
            if let [number, _, _, taken] = fields[..] {
                let Ok(number) = number.parse::<u64>() else {
                    continue;
                };
                let entry = branches.entry((file.clone(), number)).or_default();
                match taken.trim().parse::<u64>() {
                    Ok(0) => entry.1 += 1,
                    Ok(_) => entry.0 += 1,
                    // `-`: the branch's block never ran.
                    Err(_) => {}
                }
            }
        }
    }
    let stuck = branches
        .values()
        .any(|(taken, missed)| *taken > 0 && *missed > 0);
    if !stuck || cmplog.is_empty() {
        return Vec::new();
    }
    let mut addresses: Vec<u64> = cmplog.iter().flat_map(|record| record.sites).collect();
    addresses.sort_unstable();
    addresses.dedup();
    blockers_at(&branches, cmplog, &symbolize(binary, &addresses), files)
}

/// [`comparison_blockers`] with the branches parsed and the sites placed.
fn blockers_at(
    branches: &std::collections::BTreeMap<(String, u64), (usize, usize)>,
    cmplog: &[CmplogSite],
    places: &Places,
    files: &[String],
) -> Vec<ComparisonBlocker> {
    use std::collections::BTreeMap;
    let stuck: Vec<&(String, u64)> = branches
        .iter()
        .filter(|(_, (taken, missed))| *taken > 0 && *missed > 0)
        .map(|(key, _)| key)
        .collect();
    let same_file = |a: &str, b: &str| {
        a == b
            || Path::new(a)
                .canonicalize()
                .ok()
                .zip(Path::new(b).canonicalize().ok())
                .is_some_and(|(a, b)| a == b)
    };
    // Each record at the first of its sites that is a project line: an
    // intercepted memcmp's own site is the interceptor, its caller the call.
    let mut at: BTreeMap<(String, u64), (String, Vec<&CmplogSite>)> = BTreeMap::new();
    for record in cmplog {
        let place = record.sites.iter().find_map(|site| {
            places
                .get(site)
                .filter(|(_, file, _)| files.iter().any(|kept| same_file(kept, file)))
        });
        if let Some((function, file, line)) = place {
            let key = files
                .iter()
                .find(|kept| same_file(kept, file))
                .map(|kept| (kept.clone(), *line))
                .unwrap_or_else(|| (file.clone(), *line));
            at.entry(key)
                .or_insert_with(|| (function.clone(), Vec::new()))
                .1
                .push(record);
        }
    }
    let mut blockers = Vec::new();
    for key in stuck {
        let Some((function, records)) = at.get(key) else {
            continue;
        };
        let (taken, missed) = branches[key];
        let mut kinds: Vec<String> = records.iter().map(|r| r.kind.clone()).collect();
        kinds.sort();
        kinds.dedup();
        // The constant side: an `int` record's `a`; otherwise the operand
        // every record shares, else the commonest `b`.
        let shared = |side: fn(&CmplogSite) -> &str| {
            let first = side(records[0]);
            records
                .iter()
                .all(|r| side(r) == first)
                .then(|| first.to_owned())
        };
        let (wants, other): (String, fn(&CmplogSite) -> &str) =
            if let Some(int) = records.iter().find(|r| r.kind == "int") {
                (int.a.clone(), |r| r.b.as_str())
            } else if let Some(b) = shared(|r| r.b.as_str()) {
                (b, |r| r.a.as_str())
            } else if let Some(a) = shared(|r| r.a.as_str()) {
                (a, |r| r.b.as_str())
            } else {
                (records[0].b.clone(), |r| r.a.as_str())
            };
        let mut saw: Vec<String> = Vec::new();
        for record in records {
            let value = other(record);
            if !value.is_empty() && value != wants && !saw.iter().any(|s| s == value) {
                saw.push(value.to_owned());
            }
            if saw.len() == 4 {
                break;
            }
        }
        blockers.push(ComparisonBlocker {
            file: key.0.clone(),
            line: key.1,
            function: function.clone(),
            kinds,
            wants,
            saw,
            records: records.len(),
            branches_taken: taken,
            branches_not_taken: missed,
        });
    }
    blockers
}

/// Hex `bytes`, with their text when it is all printable.
fn hex_and_text(hex: &str) -> String {
    let bytes: Option<Vec<u8>> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
        .collect();
    match bytes {
        Some(bytes)
            if !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') =>
        {
            format!("{hex} ({:?})", String::from_utf8_lossy(&bytes))
        }
        _ => hex.to_owned(),
    }
}

/// `blockers.txt`: one line per blocked comparison, its place first.
fn render_blockers(blockers: &[ComparisonBlocker]) -> String {
    if blockers.is_empty() {
        return "No comparison was reached and left unpassed.\n".to_owned();
    }
    let mut out = String::from(
        "Comparisons the corpus reached but never passed: the branch ran one way only.\n\
         Operands are hex, little-endian for integers.\n\n",
    );
    for blocker in blockers {
        let saw: Vec<String> = blocker
            .saw
            .iter()
            .map(|value| hex_and_text(value))
            .collect();
        out.push_str(&format!(
            "{}:{}  {}  {}  wants {}{}  ({} record(s))\n",
            blocker.file,
            blocker.line,
            blocker.function,
            blocker.kinds.join(","),
            hex_and_text(&blocker.wants),
            if saw.is_empty() {
                String::new()
            } else {
                format!(", saw {}", saw.join(", "))
            },
            blocker.records
        ));
    }
    out
}

/// Write the harness's coverage report to `results/coverage/<harness>/`
/// (#308): `lcov.info`, the export cut to the project's files under the
/// source root; `html/`, llvm-cov's line-level report of them;
/// `functions.txt`, llvm-cov's per-function table; and `functions.json`, each
/// function's calls and lines; and `blockers.json` and `blockers.txt`, the
/// comparisons the corpus reached and never passed. Best-effort: a report
/// llvm-cov cannot render is left out and said in the harness's diagnostic.
/// Returns how many blockers it listed.
fn write_coverage_report(inputs: &ReportInputs, lcov: &str) -> usize {
    let files = report_files(lcov, inputs.hdir, inputs.source_root);
    if files.is_empty() {
        return 0;
    }
    let dir = corpus::layout::results_dir(inputs.work_dir)
        .join("coverage")
        .join(inputs.harness_id);
    let _ = std::fs::remove_dir_all(&dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return 0;
    }
    let lcov = lcov_for_files(lcov, &files);
    let _ = std::fs::write(dir.join("lcov.info"), &lcov);
    let mut table = function_table(&lcov);
    table.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    if let Ok(json) = serde_json::to_string_pretty(&table) {
        let _ = std::fs::write(dir.join("functions.json"), json + "\n");
    }
    let blockers = comparison_blockers(
        &lcov,
        &read_cmplog_sites(inputs.hdir),
        &crate::auto::layout::harness_exe(inputs.hdir, "main"),
        &files,
    );
    if let Ok(json) = serde_json::to_string_pretty(&blockers) {
        let _ = std::fs::write(dir.join("blockers.json"), json + "\n");
    }
    let _ = std::fs::write(dir.join("blockers.txt"), render_blockers(&blockers));
    let llvm_cov = |subcommand: &str| {
        let mut command = Command::new(inputs.cov);
        command
            .arg(subcommand)
            .arg(format!("-instr-profile={}", inputs.profile.display()))
            .arg(inputs.binary);
        if let Some(demangler) = llvm_tools::find("llvm-cxxfilt") {
            command.arg(format!("-Xdemangler={}", demangler.display()));
        }
        command.args(&files);
        command
    };
    let mut failures = Vec::new();
    let mut show = llvm_cov("show");
    show.args(["-format=html", "-show-line-counts-or-regions"])
        .arg(format!("-output-dir={}", dir.join("html").display()));
    match crate::command_output::output_with_timeout(&mut show, Duration::from_secs(300)) {
        Ok(out) if out.status.success() => {}
        Ok(out) => failures.push(format!("llvm-cov show: {}", diagnostic_tail(&out.stderr))),
        Err(error) => failures.push(format!("llvm-cov show: {error}")),
    }
    let mut report = llvm_cov("report");
    report.arg("-show-functions");
    match crate::command_output::output_with_timeout(&mut report, Duration::from_secs(300)) {
        Ok(out) if out.status.success() => {
            let _ = std::fs::write(dir.join("functions.txt"), &out.stdout);
        }
        Ok(out) => failures.push(format!("llvm-cov report: {}", diagnostic_tail(&out.stderr))),
        Err(error) => failures.push(format!("llvm-cov report: {error}")),
    }
    if !failures.is_empty() {
        write_coverage_diagnostic(
            inputs.hdir,
            &format!("coverage report incomplete:\n{}\n", failures.join("\n")),
        );
    }
    blockers.len()
}

fn lcov_line_file(line: &str) -> Option<&str> {
    line.rsplit_once(':').map(|(file, _)| file)
}

fn is_native_translation_unit(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "c" | "cc" | "cpp" | "cxx" | "C"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coverage_build_runs_in_its_own_directory() {
        let temp = tempfile::tempdir().unwrap();
        let command = replay_command(&temp.path().join("main_cov"));
        assert_eq!(command.get_current_dir(), Some(temp.path()));
    }

    #[test]
    fn one_harness_at_a_time_links_the_libraries_of_a_project() {
        let temp = tempfile::tempdir().unwrap();
        let target = Target::new(temp.path(), "H-C0001");
        std::fs::create_dir_all(&target.dir).unwrap();
        let probe = build_probe::probe_dir(temp.path());
        std::fs::create_dir_all(&probe).unwrap();
        let sources = [temp.path().join("extra.c"), probe.join("libproject.a")];
        assert!(take_coverage_archives(&sources[..1]).is_none());
        let recipe: CoverageBuildRecipe = serde_json::from_value(serde_json::json!({
            "schema_version": BUILD_RECIPE_SCHEMA,
            "native": true,
            "extra_sources": sources,
            "extra_includes": [],
            "standard": null,
        }))
        .unwrap();

        let archives = take_coverage_archives(&sources);
        assert!(archives.is_some());
        std::thread::scope(|scope| {
            let next = scope.spawn(|| build_main_cov(temp.path(), &target, &recipe));
            std::thread::sleep(Duration::from_millis(500));
            assert!(!next.is_finished(), "two harnesses have the archives");
            drop(archives);
            assert!(next.join().unwrap().is_err(), "no build made the archive");
        });
    }

    /// A built harness with one input, whose `make cov` runs `recipe`.
    #[cfg(unix)]
    fn target_with_cov(work: &Path, recipe: &str) -> Target {
        let target = Target::new(work, "H-C0001");
        std::fs::create_dir_all(&target.dir).unwrap();
        let queue = work.join("corpus/H-C0001/queue");
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(queue.join("1"), "input").unwrap();
        std::fs::write(target.dir.join("Makefile"), format!("cov:\n\t{recipe}\n")).unwrap();
        std::fs::write(
            target.dir.join(BUILD_RECIPE_FILE),
            r#"{"schema_version":1,"native":true,"extra_sources":[],"extra_includes":[]}"#,
        )
        .unwrap();
        target
    }

    #[cfg(unix)]
    fn script(file: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(file, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Measures `target` with the tools in `bin`: the one reason it could not,
    /// which its diagnostic has too, and what is recorded of its lane.
    #[cfg(unix)]
    fn unavailable(
        work: &Path,
        target: &Target,
        bin: &Path,
    ) -> (String, Option<crate::auto::lanes::LaneStatus>) {
        let llvm = CoverageToolFinder::in_path(bin.into());
        let bounds = ReplayBounds::unbounded(Duration::from_secs(50));
        let totals = measure(work, target, &llvm, None, &bounds);
        assert_eq!(totals.harnesses, 0);
        let reasons: Vec<_> = totals.unavailable.into_iter().collect();
        let [(reason, 1)] = &reasons[..] else {
            panic!("not one reason: {reasons:?}");
        };
        let diagnostic = target.dir.join(COVERAGE_DIAGNOSTIC_FILE);
        let diagnostic = std::fs::read_to_string(diagnostic).unwrap();
        assert!(!diagnostic.is_empty());
        let lane = crate::auto::lanes::read(&target.dir).remove(crate::auto::lanes::COVERAGE);
        (reason.clone(), lane)
    }

    /// It said nothing, and the run looked as if there was no C or C++ in it
    /// (#497).
    #[test]
    #[cfg(unix)]
    fn a_harness_without_llvms_tools_says_so() {
        let temp = tempfile::tempdir().unwrap();
        let target = target_with_cov(temp.path(), "touch built");
        let bin = tempfile::tempdir().unwrap();
        let (reason, lane) = unavailable(temp.path(), &target, bin.path());
        assert!(
            reason.starts_with("llvm-profdata and llvm-cov, ") && reason.contains("install llvm"),
            "{reason}"
        );
        let lane = lane.unwrap();
        assert_eq!((lane.built, lane.reason), (false, Some(reason)));
        assert!(!target.dir.join("built").exists(), "built for nothing");
    }

    #[test]
    #[cfg(unix)]
    fn profiles_that_llvm_profdata_refuses_are_told() {
        let temp = tempfile::tempdir().unwrap();
        let target = target_with_cov(temp.path(), "cp harness main_cov");
        script(
            &target.dir.join("harness"),
            "echo profile >\"$LLVM_PROFILE_FILE\"",
        );
        let bin = tempfile::tempdir().unwrap();
        script(&bin.path().join("llvm-cov"), "");
        script(
            &bin.path().join("llvm-profdata"),
            "echo \"warning: $3: raw profile version mismatch\" >&2; exit 1",
        );
        let (reason, lane) = unavailable(temp.path(), &target, bin.path());
        let profdata = bin.path().join("llvm-profdata");
        assert!(
            reason.starts_with(&format!("{} does not read", profdata.display()))
                && reason.contains("(raw profile version mismatch)"),
            "{reason}"
        );
        assert!(lane.unwrap().built);
    }

    #[test]
    #[cfg(unix)]
    fn an_export_that_fails_is_told_in_one_line() {
        let temp = tempfile::tempdir().unwrap();
        let target = target_with_cov(temp.path(), "cp harness main_cov");
        script(
            &target.dir.join("harness"),
            "echo profile >\"$LLVM_PROFILE_FILE\"",
        );
        let bin = tempfile::tempdir().unwrap();
        script(&bin.path().join("llvm-profdata"), "");
        let cov = bin.path().join("llvm-cov");
        script(
            &cov,
            "printf '\\nerror: no coverage data\\nmore\\n' >&2; exit 1",
        );
        let (reason, _) = unavailable(temp.path(), &target, bin.path());
        assert_eq!(
            reason,
            format!("{} failed: error: no coverage data", cov.display())
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_coverage_harness_that_does_not_build_is_counted() {
        let temp = tempfile::tempdir().unwrap();
        let target = target_with_cov(temp.path(), "@echo 'w.c:1:1: error: planted'; false");
        let bin = tempfile::tempdir().unwrap();
        for tool in ["llvm-cov", "llvm-profdata"] {
            script(&bin.path().join(tool), "");
        }
        let (reason, lane) = unavailable(temp.path(), &target, bin.path());
        assert_eq!(reason, "make main_cov failed: w.c:1:1: error: planted");
        assert_eq!(lane.unwrap().reason, Some(reason));
    }

    #[test]
    fn the_note_on_unmeasured_harnesses_gives_the_commonest_reason() {
        let note = |reasons: &[(&str, usize)]| {
            let unavailable = reasons.iter().map(|(why, n)| ((*why).to_owned(), *n));
            CoverageTotals {
                unavailable: unavailable.collect(),
                ..CoverageTotals::default()
            }
            .unavailable_note()
        };
        assert_eq!(note(&[]), None);
        assert_eq!(
            note(&[("no tools", 26)]).unwrap(),
            "line coverage unavailable for 26 harness(es): no tools"
        );
        assert_eq!(
            note(&[("a", 1), ("no tools", 4), ("b", 2)]).unwrap(),
            "line coverage unavailable for 7 harness(es): no tools (4 of them; the others: \
             harnesses/<id>/coverage-replay-diagnostic.txt)"
        );
    }

    /// The answers to so many addresses fill the pipe while the questions are
    /// still being asked.
    #[test]
    #[cfg(unix)]
    fn the_addresses_of_a_large_binary_are_placed() {
        let temp = tempfile::tempdir().unwrap();
        let source =
            "int reached(int x) {\n  return x + 1;\n}\nint main(void) { return reached(-1); }\n";
        std::fs::write(temp.path().join("w.c"), source).unwrap();
        let built = Command::new("cc")
            .current_dir(temp.path())
            .args(["-g", "-O0", "-o", "w", "w.c"])
            .status();
        if !built.is_ok_and(|status| status.success()) || symbolizer_command(temp.path()).is_none()
        {
            eprintln!("skipping: no C compiler or no symbolizer");
            return;
        }
        let binary = temp.path().join("w");
        let (send, places) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let addresses: Vec<u64> = (0..20_000).collect();
            let _ = send.send(symbolize(&binary, &addresses));
        });
        let places = places
            .recv_timeout(Duration::from_secs(60))
            .expect("the symbolizer and its caller wait for each other");
        let mut lines: Vec<u64> = places
            .into_values()
            .filter(|(function, file, _)| function == "reached" && file.ends_with("w.c"))
            .map(|(_, _, line)| line)
            .collect();
        lines.sort_unstable();
        lines.dedup();
        assert_eq!(lines, [1, 2, 3]);
    }

    /// Half of a program's lines would pass for all of them.
    #[test]
    #[cfg(unix)]
    fn a_symbolizer_that_does_not_answer_everything_places_nothing() {
        let answers = |script: &str| {
            let mut symbolizer = Command::new("sh");
            symbolizer.args(["-c", script]);
            symbolizer_answers(&mut symbolizer, 0x1000, &[0x11, 0x21])
        };
        assert_eq!(answers("cat"), Ok("0x1010\n0x1020\n".to_owned()));
        let cut = answers("head -c 100000 /dev/zero");
        assert_eq!(cut, Err("it wrote too much".to_owned()));
    }

    /// Ubuntu's `DEBUGINFOD_URLS` names a server the symbolizer would ask for
    /// the debug info of every library, one download after another.
    #[test]
    fn placing_addresses_does_not_ask_a_debuginfod_server() {
        let Some(command) = symbolizer_command(Path::new("main")) else {
            eprintln!("skipping: no symbolizer");
            return;
        };
        let mut envs = command.get_envs();
        assert!(
            envs.any(|(name, value)| name == "DEBUGINFOD_URLS"
                && value.is_some_and(|value| value.is_empty())),
            "{command:?}"
        );
    }

    /// Each call to the trace-pc callback marks the next instruction as an
    /// edge, and GNAT's symbol is the subprogram's dotted name.
    #[test]
    fn trace_pc_calls_are_the_ada_edges() {
        let listing = "\
0000000000401100 <checks__classify>:\n\
  401100:\tpush   %rbp\n\
  401101:\tcall   401090 <__sanitizer_cov_trace_pc>\n\
  401106:\tmov    %edi,%eax\n\
  40110a:\tcall   401090 <__sanitizer_cov_trace_pc>\n\
  40110f:\tret\n\
  401110:\tcall   401200 <checks__scale>\n\
  401115:\tret\n";
        assert_eq!(trace_pc_sites_in(listing, 0x400000), vec![0x1106, 0x110f]);
        assert_eq!(ada_subprogram_name("checks__classify"), "checks.classify");
        assert_eq!(ada_subprogram_name("pkg__child__put__2"), "pkg.child.put.2");
        let table = render_subprograms(&[FunctionCoverage {
            function: "checks.unused".to_owned(),
            file: "/src/checks.adb".to_owned(),
            line: 13,
            calls: None,
            lines_covered: 0,
            lines_instrumented: 2,
        }]);
        assert!(table.contains("checks.unused"), "{table}");
        assert!(table.contains("0.0%  /src/checks.adb:13"), "{table}");
    }

    /// A comparison is a blocker where its branch ran one way only: an
    /// intercepted memcmp is placed at its caller, an integer compare at its
    /// own site, and the constant side is what the branch wants.
    #[test]
    fn a_compare_whose_branch_ran_one_way_only_is_a_blocker() {
        let file = "/src/magic.c".to_owned();
        let mut branches = std::collections::BTreeMap::new();
        branches.insert((file.clone(), 9), (1, 1));
        branches.insert((file.clone(), 11), (1, 1));
        branches.insert((file.clone(), 20), (2, 0));
        let record = |kind: &str, sites: [u64; 2], a: &str, b: &str| CmplogSite {
            kind: kind.to_owned(),
            sites,
            a: a.to_owned(),
            b: b.to_owned(),
        };
        let cmplog = vec![
            record("int", [0x900, 0x100], "dec0fe5a", ""),
            record("memcmp", [0x50, 0xb00], "41414141", "515a2178"),
            record("memcmp", [0x50, 0xb00], "41424141", "515a2178"),
            record("int", [0x2000, 0x100], "07000000", ""),
        ];
        let mut places = Places::new();
        places.insert(0x900, ("parse".to_owned(), file.clone(), 9));
        places.insert(0x50, ("__interceptor_bcmp".to_owned(), "??".to_owned(), 1));
        places.insert(0xb00, ("parse".to_owned(), file.clone(), 11));
        places.insert(
            0x100,
            ("bhf_run_one".to_owned(), "/w/main.c".to_owned(), 92),
        );
        places.insert(0x2000, ("parse".to_owned(), file.clone(), 20));
        let blockers = blockers_at(&branches, &cmplog, &places, std::slice::from_ref(&file));
        assert_eq!(blockers.len(), 2, "{blockers:#?}");
        assert_eq!(
            (blockers[0].line, blockers[0].wants.as_str()),
            (9, "dec0fe5a")
        );
        assert_eq!(blockers[0].kinds, ["int"]);
        assert_eq!(
            (blockers[1].line, blockers[1].wants.as_str()),
            (11, "515a2178")
        );
        assert_eq!(blockers[1].saw, ["41414141", "41424141"]);
        assert_eq!(blockers[1].records, 2);
        let text = render_blockers(&blockers);
        assert!(
            text.contains(
                "/src/magic.c:11  parse  memcmp  wants 515a2178 (\"QZ!x\"), saw 41414141 (\"AAAA\")"
            ),
            "{text}"
        );
        assert_eq!(
            render_blockers(&[]),
            "No comparison was reached and left unpassed.\n"
        );
    }

    /// The report's lcov keeps the source root's files, and its function
    /// table counts each function's calls and the lines up to the next one.
    #[test]
    fn the_report_keeps_the_projects_files_and_tables_each_function() {
        let root = crate::test_support::TestDir::new("coverage-report-unit");
        let src = root.join("src");
        let harness = root.join("work/harnesses/H-1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&harness).unwrap();
        let parse = src.join("parse.c");
        std::fs::write(&parse, "").unwrap();
        let elsewhere = root.join("vendor.c");
        std::fs::write(&elsewhere, "").unwrap();
        let lcov = format!(
            "SF:{}\nFN:2,parse\nFN:9,unused\nFNDA:4,parse\nFNDA:0,unused\n\
             DA:3,4\nDA:4,0\nDA:10,0\nend_of_record\n\
             SF:{}\nFN:1,vendor\nDA:1,1\nend_of_record\n\
             SF:{}\nFN:1,main\nDA:1,1\nend_of_record\n",
            parse.display(),
            elsewhere.display(),
            harness.join("main.c").display()
        );
        let files = report_files(&lcov, &harness, Some(&src));
        assert_eq!(files, vec![parse.display().to_string()]);
        let kept = lcov_for_files(&lcov, &files);
        assert_eq!(kept.matches("SF:").count(), 1, "{kept}");
        assert_eq!(
            function_table(&kept),
            vec![
                FunctionCoverage {
                    function: "parse".to_owned(),
                    file: parse.display().to_string(),
                    line: 2,
                    calls: Some(4),
                    lines_covered: 1,
                    lines_instrumented: 2,
                },
                FunctionCoverage {
                    function: "unused".to_owned(),
                    file: parse.display().to_string(),
                    line: 9,
                    calls: Some(0),
                    lines_covered: 0,
                    lines_instrumented: 1,
                },
            ]
        );
    }

    #[test]
    fn lcov_export_yields_only_executed_lines() {
        let lcov = "\
TN:\n\
SF:/proj/parse.c\n\
DA:4,0\n\
DA:5,12\n\
DA:6,3\n\
end_of_record\n\
SF:/proj/other.c\n\
DA:1,0\n\
end_of_record\n";
        let (covered, instrumented) = parse_lcov(lcov);
        assert_eq!(covered, vec!["/proj/parse.c:5", "/proj/parse.c:6"]);
        // The denominator counts every instrumented line, including the zero-hit
        // records the covered set drops. Without it, "2 lines covered" cannot be
        // turned into a coverage figure.
        assert_eq!(
            instrumented, 4,
            "all four DA records are instrumented lines, hit or not"
        );
    }

    #[test]
    fn a_wholly_unexecuted_file_still_contributes_to_the_denominator() {
        // The pathological case the old covered-only parse hid: a target whose
        // corpus reached nothing at all reported an empty set and no scale, so
        // "0 lines" and "no coverage build" were indistinguishable.
        let lcov = "\
TN:\n\
SF:/proj/never.c\n\
DA:1,0\n\
DA:2,0\n\
DA:3,0\n\
end_of_record\n";
        let (covered, instrumented) = parse_lcov(lcov);
        assert!(covered.is_empty());
        assert_eq!(instrumented, 3);
    }

    #[test]
    fn successful_repair_build_recipe_round_trips_exact_inputs() {
        let root = tempfile::tempdir().unwrap();
        let harness = root.path().join("harness");
        std::fs::create_dir_all(&harness).unwrap();
        let sources = vec![
            PathBuf::from("/project/parser.c"),
            PathBuf::from("/repair/stub.c"),
        ];
        let includes = vec![
            PathBuf::from("/project/include"),
            PathBuf::from("/repair/include"),
        ];

        persist_build_recipe(
            &harness,
            &RecipeBuild {
                work_dir: root.path(),
                extra_sources: &sources,
                extra_includes: &includes,
                standard: Some("gnu11".to_owned()),
                native: true,
                cpp: false,
                compiler_family: Some(harness_gen::compiler_family::CompilerFamily::Clang),
                recorded_by: "auto",
            },
        );
        let recipe = read_build_recipe(&harness).expect("native recipe");

        assert_eq!(recipe.schema_version, BUILD_RECIPE_SCHEMA);
        assert_eq!(recipe.extra_sources, sources);
        assert_eq!(recipe.extra_includes, includes);
        assert_eq!(recipe.standard.as_deref(), Some("gnu11"));
        assert_eq!(recipe.compiler_family.as_deref(), Some("clang"));
        assert_eq!(recipe.recorded_by.as_deref(), Some("auto"));
    }

    /// A recipe an earlier bhf wrote (schema 1, without the fields schema 2
    /// added) still drives the coverage build.
    #[test]
    fn a_schema_1_recipe_still_reads() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(BUILD_RECIPE_FILE),
            r#"{"schema_version":1,"native":true,"extra_sources":["/p/stub.c"],
                "extra_includes":[],"standard":"gnu89"}"#,
        )
        .unwrap();
        let recipe = read_build_recipe(root.path()).expect("a v1 recipe reads");
        assert_eq!(recipe.extra_sources, [PathBuf::from("/p/stub.c")]);
        assert_eq!(recipe.standard.as_deref(), Some("gnu89"));
        assert!(recipe.extra_compile_flags.is_empty());
        assert_eq!(recipe.compat_flags, CompatFlags::default());
        std::fs::write(
            root.path().join(BUILD_RECIPE_FILE),
            r#"{"schema_version":3,"native":true,"extra_sources":[],"extra_includes":[],
                "standard":null}"#,
        )
        .unwrap();
        assert!(
            read_build_recipe(root.path()).is_none(),
            "a newer schema is not guessed at"
        );
    }

    /// The work dir's `c_compat.mk` is recorded for a C build, for every
    /// compiler family.
    #[test]
    fn the_recipe_records_the_c_compatibility_flags() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("c_compat.mk"),
            "C_COMPAT_FLAGS := -fcommon\n",
        )
        .unwrap();
        let flags = work_dir_compat_flags(root.path(), false);
        assert_eq!(flags.clang, ["-fcommon"]);
        assert_eq!(flags.gcc, ["-fcommon"]);
        // A C++ build takes `cxx_compat.mk`, each compiler its own spelling.
        assert_eq!(
            work_dir_compat_flags(root.path(), true),
            CompatFlags::default()
        );
        std::fs::write(
            root.path().join(crate::auto::attempt::CXX_COMPAT_FILE),
            "# note\nCXX_COMPAT_FLAGS_CLANG := -fms-extensions\nCXX_COMPAT_FLAGS_GCC := -fpermissive\n",
        )
        .unwrap();
        let cpp = work_dir_compat_flags(root.path(), true);
        assert_eq!(cpp.clang, ["-fms-extensions"]);
        assert_eq!(cpp.gcc, ["-fpermissive"]);
    }

    #[test]
    fn cross_build_recipe_is_not_replayed_as_host_coverage() {
        let root = tempfile::tempdir().unwrap();
        persist_build_recipe(
            root.path(),
            &RecipeBuild {
                work_dir: root.path(),
                extra_sources: &[],
                extra_includes: &[],
                standard: None,
                native: false,
                cpp: false,
                compiler_family: None,
                recorded_by: "auto",
            },
        );
        assert!(read_build_recipe(root.path()).is_none());
    }

    #[test]
    fn coverage_oracle_uses_repo_root_above_nested_testing_directory() {
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("re2");
        let source = repo.join("re2/parse.cc");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("re2/testing")).unwrap();
        std::fs::write(&source, "// parse\n").unwrap();

        assert_eq!(
            coverage_project_root_of(&source).as_deref(),
            Some(repo.as_path())
        );
    }

    #[test]
    fn expert_oracle_recovers_generated_compile_context_include_roots() {
        let harness = tempfile::tempdir().unwrap();
        std::fs::write(
            harness.path().join("Makefile"),
            "INCLUDES = -I . -iquote /project/re2 -idirafter /project/re2\n\
             COMPILE_DB_FLAGS = -I /project -I /deps/abseil -fPIC\n",
        )
        .unwrap();

        assert_eq!(
            harness_context_include_dirs(harness.path()),
            vec![
                PathBuf::from("."),
                PathBuf::from("/project/re2"),
                PathBuf::from("/project"),
                PathBuf::from("/deps/abseil"),
            ]
        );
    }

    #[test]
    fn expert_oracle_recovers_direct_source_closure_from_makefile() {
        let project = tempfile::tempdir().unwrap();
        let harness = tempfile::tempdir().unwrap();
        let primary = project.path().join("snappy.cc");
        let support = project.path().join("snappy-sinksource.cc");
        std::fs::write(&primary, "// primary\n").unwrap();
        std::fs::write(&support, "// support\n").unwrap();
        std::fs::write(
            harness.path().join("Makefile"),
            // Spelled as generated Makefiles spell paths (`/` on Windows).
            format!(
                "main_cov:\n\t$(COV_CXX) -o $@ main.cpp {} {} $(AUTO_EXTRA_SOURCES)\n",
                harness_gen::build_safety::make_path(&primary),
                harness_gen::build_safety::make_path(&support)
            ),
        )
        .unwrap();

        assert_eq!(
            harness_context_sources(harness.path(), project.path()),
            vec![primary, support]
        );
    }

    #[test]
    fn a_fraction_needs_a_denominator() {
        // "0%" and "nothing was instrumented" are different statements, and
        // reporting the second as the first is how a broken coverage build gets
        // mistaken for a target the fuzzer failed to reach.
        let nothing = CoverageTotals::default();
        assert_eq!(nothing.fraction(), None);

        let measured = CoverageTotals {
            harnesses: 2,
            covered_lines: 589,
            instrumented_lines: 2458,
            ..CoverageTotals::default()
        };
        let fraction = measured.fraction().expect("instrumented lines present");
        assert!((fraction - 0.2396).abs() < 0.001, "got {fraction}");
    }

    #[test]
    fn expert_required_macro_and_sequence_tail_are_normalized() {
        let definitions = required_expert_definitions(
            "#ifndef ENCODING_FOR_FUZZING\n#  error required\n#endif\n",
        );
        assert_eq!(definitions, ["-DENCODING_FOR_FUZZING=UTF-8"]);

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("sequence-layout.json"),
            r#"{"control_len":42,"portfolio_lanes":4}"#,
        )
        .unwrap();
        assert_eq!(sequence_control_len(root.path()), 42);
    }

    #[test]
    fn cpp_expert_harness_matches_a_qualified_signature_by_class_and_call() {
        let expert = r#"
            #include "tinyxml2.h"
            int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
                tinyxml2::XMLDocument document;
                return document.Parse(reinterpret_cast<const char *>(data), size);
            }
        "#;
        assert!(expert_source_mentions_target(
            expert,
            "tinyxml2::XMLDocument::Parse(const char *, size_t)"
        ));
        assert!(!expert_source_mentions_target(
            "OtherDocument document; document.Parse(data);",
            "tinyxml2::XMLDocument::Parse(const char *, size_t)"
        ));
    }

    #[test]
    fn portable_expert_coverage_compares_interpreted_line_sidecars() {
        let root = tempfile::tempdir().unwrap();
        let harness = root.path().join("H-PY001-00000001");
        std::fs::create_dir_all(&harness).unwrap();
        std::fs::write(
            harness.join("result.json"),
            r#"{"source_path":"/project/parser.py","name":"parse"}"#,
        )
        .unwrap();
        std::fs::write(
            harness.join("covered-lines.txt"),
            "/project/parser.py:10\n/project/parser.py:11\n/project/parser.py:13\n",
        )
        .unwrap();
        let expert = root.path().join("expert-covered-lines.txt");
        std::fs::write(
            &expert,
            "/project/parser.py:10\n/project/parser.py:11\n/project/parser.py:12\n",
        )
        .unwrap();

        run_external_expert_coverage_oracle(&harness, "H-PY001-00000001", &expert);

        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(harness.join(EXPERT_ORACLE_FILE)).unwrap())
                .unwrap();
        assert_eq!(report["target"], "parse");
        assert_eq!(report["verdict"], "expert_has_marginal_coverage");
        assert_eq!(report["overlap_lines"], 2);
        assert_eq!(report["expert_only_lines"], 1);
        assert_eq!(report["generated_only_lines"], 1);
        assert_eq!(report["common_instrumented_files"], 1);
        assert_eq!(report["generated_instrumented_lines"], 0);
    }

    #[test]
    fn portable_expert_coverage_refuses_disjoint_file_coordinates() {
        let root = tempfile::tempdir().unwrap();
        let harness = root.path().join("H-PY002-00000002");
        std::fs::create_dir_all(&harness).unwrap();
        std::fs::write(harness.join("covered-lines.txt"), "/auto/parser.py:10\n").unwrap();
        let expert = root.path().join("expert-covered-lines.txt");
        std::fs::write(&expert, "/expert/parser.py:10\n").unwrap();

        run_external_expert_coverage_oracle(&harness, "H-PY002-00000002", &expert);

        assert!(!harness.join(EXPERT_ORACLE_FILE).exists());
    }

    /// bhf's harness and runtime lines are not the project's coverage: an
    /// 11-line target reported 44 of 457 lines with them.
    #[test]
    fn coverage_counts_only_the_projects_lines() {
        let hdir = Path::new("/w/harnesses/H-C0001");
        let lcov = "SF:/src/proj/heap_write.c\nDA:6,3\nDA:7,0\nend_of_record\n\
                    SF:/w/harnesses/H-C0001/main.c\nDA:57,9\nDA:58,9\nend_of_record\n\
                    SF:/w/harnesses/H-C0001/repairs/auto_stubs.c\nDA:3,1\nend_of_record\n\
                    SF:/home/u/.cache/bhf/runtime-ab12/c_runtime/bhf_decode.h\nDA:47,9\nend_of_record\n\
                    SF:/src/proj/c_runtime/runtime.c\nDA:2,1\nend_of_record\n";
        let measurement = parse_lcov_project(lcov, hdir);
        assert_eq!(
            measurement.covered,
            [
                "/src/proj/heap_write.c:6",
                "/src/proj/c_runtime/runtime.c:2"
            ]
        );
        assert_eq!(measurement.instrumented, 3);
    }
}
