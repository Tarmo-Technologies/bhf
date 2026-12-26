// SPDX-License-Identifier: Apache-2.0

//! Native Go fuzzing lane (M3.3): generate a harness `main` package that imports
//! the target package via a module `replace`, `go build` it to
//! `harnesses/<id>/main`, and let the builtin engine drive it over the
//! `BHF_FRAMED` fork-server protocol — the SAME execution path as the C/Rust
//! lanes, no third-party fuzzer.
//!
//! The target's module is compiled with the counters and the comparison calls that
//! the Go compiler adds for a fuzzer, as `go test -fuzz` has it done
//! (`-d=libfuzzer`). The harness's own runtime (`go_runtime/bhf_counters.go`) speaks
//! what `c_runtime/bhf_driver.c` does: edges and hit counts in the engine's maps,
//! inputs that show nothing new answered without a look at the maps, many of them in
//! one round, and the operands of the comparisons when the engine asks for them. It
//! needs neither cgo nor a C compiler. A module that does not build so gets the
//! block counters of `go build -cover` (`go_runtime/bhf_blocks.go`): per input the
//! SET of blocks that ran, ignoring the count VALUE so a loop's trip count is never
//! false novelty. Parsing Go's internal covcounters format is version-guarded: a
//! mismatch folds nothing (graceful black-box fallback), never a wrong signal.
//!
//! Go is compiled + statically typed, so the harness decodes by the parameter's
//! declared type. A Go panic (nil deref, index OOB, divide-by-zero, ...) is
//! `recover`ed and reported as a finding, except a `Must` function's
//! documented panic when the target is a `Must` function, and
//! `template.Must`'s (`GO_CONTRACT_PANIC_RUNTIME`); an unrecoverable
//! `fatal error` crashes the process and the engine catches the death. A missing `go` toolchain, a method (needs a receiver), or an
//! unsupported parameter type skips cleanly (the GNAT-less rule). A target
//! outside every module is copied into a module of its own
//! ([`loose_package_module`]).

use crate::auto::candidate::Candidate;
use crate::coverage_kind::{GO_BLOCKS_TAG, GO_COUNTERS_TAG};
use go_parser::{
    parse_go_data_types, parse_go_functions, parse_go_package, GoDataType, GoFunc, GoParam,
};
use harness_gen::arg_layout::{ArgLayout, LayoutStep, ParamLayout};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

pub enum GoBuildResult {
    Built {
        /// Under `--force`: what the generator had to synthesize to make the call
        /// compile (an undrivable parameter's zero value, a zero-valued receiver).
        /// `None` for every normal build. The attempt loop records it as
        /// [`crate::auto::repair::Repair::ForcedSyntheticParams`] so the report
        /// floors the target's findings — a nil map or zero receiver can panic on
        /// its own account, and that must never read as a confirmed defect.
        forced: Option<String>,
    },
    Failed {
        reason: String,
        skip: bool,
    },
    /// The harness built, but it fails before it reads an input: a package
    /// `init` panicked, or the process exited, as it loaded. Every input would
    /// hit it, so it is the target's environment (often the Go release), not a
    /// finding. `reason` names the package and the panic.
    NotEntered {
        reason: String,
    },
}

/// Set in a Go harness's environment, it makes `main` return before it reads
/// an input, once every package's `init` has run: the build's load gate.
const GO_LOAD_ONLY_ENV: &str = "BHF_GO_LOAD_ONLY";

fn probe_go() -> Option<PathBuf> {
    which::which("go").ok()
}

pub fn build_go_harness(
    candidate: &Candidate,
    work_dir: &Path,
    harness_id: &str,
    _source_root: &Path,
    force: bool,
) -> GoBuildResult {
    let Some(go) = probe_go() else {
        return GoBuildResult::Failed {
            reason: "no `go` toolchain found; install Go to fuzz Go (the lane skips \
                     cleanly, like a GNAT-less Ada skip)"
                .to_owned(),
            skip: true,
        };
    };

    // A native fuzz test is the project's own harness: build it, not one of ours.
    if crate::auto::provided::is_go_fuzz_test(candidate) {
        return build_go_fuzz_test(&go, candidate, work_dir, harness_id);
    }

    let (func, siblings, data_types) = match resolve_target(candidate) {
        Ok(pair) => pair,
        Err(reason) => return GoBuildResult::Failed { reason, skip: true },
    };
    // A method needs a receiver value. Prefer a REAL one from a sibling no-arg
    // constructor; failing that, and only under `--force`, synthesize the zero
    // value — it exists for every Go type, and taking its address satisfies a
    // pointer receiver without passing nil (which would panic on first field
    // access — our fault, not the target's).
    let state_feeder = target_rank::go_rank::find_stateful_byte_feeder(&func, &siblings);
    let receiver = match receiver_synthesis(&func, &siblings, force) {
        Ok(r) => r,
        Err(reason) => return GoBuildResult::Failed { reason, skip: true },
    };

    let target_abs = candidate
        .source_path
        .canonicalize()
        .unwrap_or_else(|_| candidate.source_path.clone());

    // Build the decode/call body; an unsupported required param type skips cleanly
    // (unforced) or is synthesized as its zero value (forced).
    let call = match generate_call_with_data_types(
        &func,
        receiver.as_ref(),
        state_feeder,
        &data_types,
        &siblings,
        force,
    ) {
        Ok(c) => c,
        Err(reason) => return GoBuildResult::Failed { reason, skip: true },
    };
    let body = call.body;
    let forced = call.forced_detail;

    let auto_dir = crate::auto::layout::harness_dir(work_dir, harness_id);
    if let Err(e) = std::fs::create_dir_all(&auto_dir) {
        return GoBuildResult::Failed {
            reason: format!("create {}: {e}", auto_dir.display()),
            skip: false,
        };
    }

    // The enclosing Go module (go.mod), so the harness can import the target
    // package by its module import path. A package outside every module (a
    // GOPATH-era tree, a loose directory of `.go` files) is copied into a module
    // of its own.
    let (mod_root, module_path, import_path) = match find_go_module(&target_abs) {
        Some((mod_root, module_path)) => {
            let import_path = compute_import_path(&module_path, &mod_root, &target_abs);
            (mod_root, module_path, import_path)
        }
        None => match loose_package_module(&target_abs, &auto_dir, &func.package) {
            Ok((mod_root, module_path)) => (mod_root, module_path.clone(), module_path),
            Err(reason) => {
                return GoBuildResult::Failed {
                    reason,
                    skip: false,
                }
            }
        },
    };

    let must_target = target_rank::go_rank::is_must_function_name(&func.name);
    let main_go = generate_main_go(&import_path, &body, must_target);
    let harness_files =
        std::iter::once(("bhf_harness.go", main_go.as_str())).chain(GO_RUNTIME_FILES);
    for (name, text) in harness_files {
        if let Err(e) = std::fs::write(auto_dir.join(name), text) {
            return GoBuildResult::Failed {
                reason: format!("write harness {name}: {e}"),
                skip: false,
            };
        }
    }
    if let Err(error) = append_json_seed_dictionary(&auto_dir, &call.json_seed_tokens) {
        return GoBuildResult::Failed {
            reason: format!("write structured Go seed dictionary: {error}"),
            skip: false,
        };
    }
    let layout_file = auto_dir.join(harness_gen::arg_layout::ARG_LAYOUT_FILE);
    let written = match &call.layout {
        Some(layout) => layout.write(&auto_dir),
        None if layout_file.exists() => std::fs::remove_file(&layout_file),
        None => Ok(()),
    };
    if let Err(error) = written {
        return GoBuildResult::Failed {
            reason: format!("write {}: {error}", layout_file.display()),
            skip: false,
        };
    }
    if let Err(error) = write_structured_seed_inputs(&auto_dir, &call.structured_seed_inputs) {
        return GoBuildResult::Failed {
            reason: format!("write structured Go starting inputs: {error}"),
            skip: false,
        };
    }
    if let Err(e) = write_harness_go_mod(&auto_dir, &mod_root, &module_path) {
        return GoBuildResult::Failed {
            reason: format!("write go.mod: {e}"),
            skip: false,
        };
    }
    // `main.exe` on Windows, so the harness runs from cmd and PowerShell too.
    let bin = auto_dir.join(crate::auto::layout::harness_exe_name("main"));
    let scope = GoCoverageScope {
        module_path: &module_path,
        import_path: &import_path,
    };
    let build = resolve_and_build(&go, &auto_dir, &mod_root, &bin, &scope);
    match build {
        Ok(out) if out.status.success() && bin.is_file() => match load_harness(&bin, &auto_dir) {
            Err(reason) => GoBuildResult::NotEntered { reason },
            Ok(_) => GoBuildResult::Built { forced },
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            // A target needing external modules we can't fetch offline, or a newer Go
            // toolchain than installed, is an ENVIRONMENT limit, not a bhf failure
            // — skip cleanly.
            let skip = is_unresolved(&out)
                || stderr.contains("toolchain not available")
                || stderr.contains("download go1")
                || stderr.contains("requires go >=");
            GoBuildResult::Failed {
                reason: format!("go build failed: {}", stderr.lines().last().unwrap_or("")),
                skip,
            }
        }
        Err(e) => GoBuildResult::Failed {
            reason: format!("could not run go build: {e}"),
            skip: false,
        },
    }
}

/// Write the go.mod of the harness in `auto_dir`, for the target's module at
/// `mod_root`, and beside it the sums of what that module needs.
fn write_harness_go_mod(
    auto_dir: &Path,
    mod_root: &Path,
    module_path: &str,
) -> std::io::Result<()> {
    let go_mod = format!(
        "module {harness_module}\n\ngo 1.21\n\nrequire {module_path} {version}\n\nreplace {module_path} => {root}\n{others}",
        harness_module = harness_module_path(module_path),
        version = placeholder_module_version(module_path),
        // go.mod uses Go string-literal quoting, not shell quoting. A bare
        // local replacement path breaks when the source directory has spaces.
        // The copy of a package outside every module is named relative to the
        // go.mod: it moves with the harness dir (a capsule ships both), and
        // no spelling of the dir (a Windows 8.3 short name) has to match.
        root = serde_json::to_string(&match mod_root.strip_prefix(auto_dir) {
            Ok(relative) => format!("./{}", relative.to_string_lossy().replace('\\', "/")),
            Err(_) => mod_root.to_string_lossy().into_owned(),
        })
        .expect("serializing a path string cannot fail"),
        others = other_modules(mod_root, module_path),
    );
    copy_go_sum(mod_root, auto_dir);
    std::fs::write(auto_dir.join("go.mod"), go_mod)
}

/// The sums of what the module at `mod_root` needs, for the harness in `auto_dir`:
/// nothing then has to ask the network for them. Go adds to the file, also where the
/// project's is read-only.
fn copy_go_sum(mod_root: &Path, auto_dir: &Path) {
    if let Ok(sums) = std::fs::read(mod_root.join("go.sum")) {
        let _ = std::fs::write(auto_dir.join("go.sum"), sums);
    }
}

/// Resolve the dependencies of the harness in `auto_dir`, for the target's module at
/// `mod_root`, and build it.
fn resolve_and_build(
    go: &Path,
    auto_dir: &Path,
    mod_root: &Path,
    bin: &Path,
    scope: &GoCoverageScope,
) -> std::io::Result<std::process::Output> {
    let place = GoPlace::of_its_own(auto_dir);
    // `go mod tidy` reaches the module graph and can sit indefinitely on a wedged
    // proxy or a huge closure, so it is bounded like every other spawn.
    let mut tidy = place.go(go);
    tidy.args(["mod", "tidy"]);
    let _ =
        crate::command_output::output_with_timeout(&mut tidy, std::time::Duration::from_secs(300));
    let mut build = go_build_harness(go, auto_dir, bin, scope, &place);
    // Many modern modules DECLARE a newer `go` directive than the installed
    // toolchain but never use its features. Under GOTOOLCHAIN=local that
    // directive HARD-fails the build ("module … requires go >= 1.2x"), which
    // previously blocked every such module wholesale. Retry once with a
    // `-overlay` that lowers the TARGET module's go.mod directive to the local
    // toolchain — non-mutating (the scanned tree is never edited). A module
    // whose code is actually version-compatible now builds; one that genuinely
    // uses newer features still fails on the real symbol and skips cleanly.
    let mut lowered = None;
    if build.as_ref().is_ok_and(is_version_gated) {
        lowered = write_lowered_go_overlay(auto_dir, mod_root, go);
        if lowered.is_some() {
            let overlay = lowered.as_deref();
            build = go_build_harness(go, auto_dir, bin, scope, &GoPlace { overlay, ..place });
        }
    }
    if build.as_ref().is_ok_and(is_unresolved) {
        let inside = go_build_inside(go, auto_dir, mod_root, bin, scope, lowered.as_deref());
        if inside.as_ref().is_some_and(|out| out.status.success()) {
            return Ok(inside.expect("it was built"));
        }
    }
    if build.as_ref().is_ok_and(|out| out.status.success()) {
        drop_unneeded_directories(auto_dir);
    }
    build
}

/// The build's load gate (#398): run the built harness with
/// [`GO_LOAD_ONLY_ENV`] set, so every package's `init` runs and `main` returns
/// before it reads an input. A run that fails failed before the target could
/// be called, on whatever input: a dependency's `init` that refuses this Go
/// release, a `log.Fatal` as a package loads. Returns why, naming the package
/// whose `init` panicked when the stack shows one.
///
/// One that loads says how many edges have a counter: that number, or `None`
/// for a build that cannot tell, and when the run could not be started or was
/// cut off (a hang as it loads is the fuzz pass's to report).
fn load_harness(bin: &Path, dir: &Path) -> Result<Option<usize>, String> {
    let mut command = Command::new(bin);
    command
        .env(GO_LOAD_ONLY_ENV, "1")
        .env_remove("BHF_FRAMED")
        .current_dir(dir)
        .stdin(std::process::Stdio::null());
    let Ok((out, timed_out)) = crate::command_output::output_with_timeout_flagged(
        &mut command,
        std::time::Duration::from_secs(60),
    ) else {
        return Ok(None);
    };
    if out.status.success() || timed_out {
        return Ok(edges_reported(&String::from_utf8_lossy(&out.stdout)));
    }
    Err(load_failure_reason(
        &String::from_utf8_lossy(&out.stderr),
        &out.status.to_string(),
    ))
}

/// What a harness that loaded says of its edges. A package's `init` may print, too.
fn edges_reported(stdout: &str) -> Option<usize> {
    stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("bhf edges: "))
        .next_back()?
        .parse()
        .ok()
}

/// Why a harness that ran no input failed, from its stderr: the panic and the
/// package whose `init` raised it, or else the last thing it printed.
fn load_failure_reason(stderr: &str, status: &str) -> String {
    let panic = stderr.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("panic: ")
            .or_else(|| line.strip_prefix("fatal error: "))
    });
    let tail = "before it read an input, so every input fails the same way. That is the \
                target's environment (often the Go release: try the one the project \
                supports), not a finding";
    match (panic, init_frame_package(stderr)) {
        (Some(message), Some(package)) => format!(
            "the harness never reached the target: package `{package}` panicked in its \
             init (`{message}`) {tail}"
        ),
        (Some(message), None) => format!(
            "the harness never reached the target: it panicked as its packages loaded \
             (`{message}`) {tail}"
        ),
        (None, _) => {
            let last = stderr
                .lines()
                .map(str::trim)
                .rfind(|line| !line.is_empty() && !line.starts_with("warning: GOCOVERDIR"))
                .unwrap_or("no output");
            format!(
                "the harness never reached the target: it exited ({status}) as its \
                 packages loaded (`{last}`) {tail}"
            )
        }
    }
}

/// The package of the outermost package-`init` frame in a Go traceback:
/// `example.com/lib.init.0()` or `example.com/lib.init()` (a package-level
/// variable's initializer), and the closures inside them
/// (`example.com/lib.init.0.func1(...)`). The outermost, because the runtime
/// calls a package's `init` itself, below anything it calls.
fn init_frame_package(stderr: &str) -> Option<String> {
    stderr.lines().rev().find_map(|line| {
        if line.starts_with(char::is_whitespace) {
            return None;
        }
        // A frame's function has no spaces (`panic: …` and `created by …` do).
        let function = line.trim_end().split_once('(').map(|(name, _)| name)?;
        if function.is_empty() || function.contains(char::is_whitespace) {
            return None;
        }
        // Past the import path, the package name and the function are
        // dot-separated.
        let slash = function.rfind('/').map_or(0, |at| at + 1);
        let (dir, last) = function.split_at(slash);
        let mut parts = last.split('.');
        let package = parts.next()?;
        let rest: Vec<&str> = parts.collect();
        // A package path element may itself hold dots (`yaml.v3`): the `init`
        // is the first element that reads so. A method's receiver
        // (`lib.(*T).init`) is not part of a path.
        let init = rest.iter().position(|part| *part == "init")?;
        if rest[..init]
            .iter()
            .any(|part| part.is_empty() || part.contains(['(', ')', '*', '[']))
        {
            return None;
        }
        let after = &rest[init + 1..];
        let numbered = after
            .first()
            .is_some_and(|part| part.parse::<u32>().is_ok());
        let closures = &after[usize::from(numbered)..];
        if !closures.iter().all(|part| {
            part.strip_prefix("func")
                .is_some_and(|n| n.parse::<u32>().is_ok())
                || part.parse::<u32>().is_ok()
        }) {
            return None;
        }
        let path = std::iter::once(package)
            .chain(rest[..init].iter().copied())
            .collect::<Vec<_>>()
            .join(".");
        Some(format!("{dir}{path}"))
    })
}

/// The target plus every function parsed from its file — the siblings a receiver
/// constructor is looked for among.
fn resolve_target(candidate: &Candidate) -> Result<(GoFunc, Vec<GoFunc>, Vec<GoDataType>), String> {
    let source = crate::source_text::read_source_text(&candidate.source_path)
        .map_err(|e| format!("read {}: {e}", candidate.source_path.display()))?;
    let target_functions =
        parse_go_functions(&source).map_err(|_| "failed to parse Go target source".to_owned())?;
    let target = target_functions
        .iter()
        .find(|func| func.name == candidate.name && func.line == candidate.line)
        .cloned()
        .ok_or_else(|| format!("target `{}` no longer present in source", candidate.name))?;
    let mut functions = Vec::new();
    let mut data_types = Vec::new();
    let package_dir = candidate
        .source_path
        .parent()
        .ok_or_else(|| "Go target source has no package directory".to_owned())?;
    for path in package_sources(package_dir, None) {
        let package_source = if path == candidate.source_path {
            source.clone()
        } else {
            crate::source_text::read_source_text(&path)
                .map_err(|error| format!("read Go package '{}': {error}", path.display()))?
        };
        let package = parse_go_package(&package_source)
            .map_err(|_| format!("parse Go package clause '{}': invalid", path.display()))?;
        if package != target.package {
            continue;
        }
        let file_functions = parse_go_functions(&package_source)
            .map_err(|_| format!("parse Go package '{}': functions", path.display()))?;
        functions.extend(file_functions);
        data_types.extend(
            parse_go_data_types(&package_source)
                .map_err(|_| format!("parse Go package '{}': types", path.display()))?,
        );
    }
    if functions.is_empty() {
        functions = target_functions;
    }
    Ok((target, functions, data_types))
}

/// Local Go toolchain language version as `MAJOR.MINOR` ("1.22"), from
/// `go env GOVERSION` ("go1.22.2"). None if it can't be parsed.
fn local_go_minor(go: &Path) -> Option<String> {
    let mut version_probe = Command::new(go);
    version_probe
        .args(["env", "GOVERSION"])
        .env("GOTOOLCHAIN", "local");
    let out = crate::command_output::output_with_timeout(
        &mut version_probe,
        std::time::Duration::from_secs(30),
    )
    .ok()?;
    parse_go_minor(&String::from_utf8_lossy(&out.stdout))
}

/// Parse `go1.22.2` / `go1.24` into `1.22` / `1.24`. None if not a `goX.Y…`
/// string (a `devel …` toolchain, empty output, ...).
fn parse_go_minor(goversion: &str) -> Option<String> {
    let version = goversion.trim().strip_prefix("go")?;
    let mut parts = version.split('.');
    let major = parts.next()?;
    let minor: String = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if !major.is_empty() && major.chars().all(|c| c.is_ascii_digit()) && !minor.is_empty() {
        Some(format!("{major}.{minor}"))
    } else {
        None
    }
}

/// Write a `go build -overlay` JSON that maps the target module's go.mod to a
/// copy whose `go` directive is lowered to the local toolchain (and any pinned
/// `toolchain` line dropped), so a build gated only by a declared-too-new
/// directive can proceed WITHOUT mutating the scanned tree. Returns the overlay
/// file path, or None if the local version is unknown or any file op fails.
fn write_lowered_go_overlay(auto_dir: &Path, mod_root: &Path, go: &Path) -> Option<PathBuf> {
    let local = local_go_minor(go)?;
    let gomod = mod_root.join("go.mod");
    let src = std::fs::read_to_string(&gomod).ok()?;
    let lowered = lower_go_mod_directive(&src, &local);
    let lowered_path = auto_dir.join("bhf_lowered_go.mod");
    std::fs::write(&lowered_path, lowered).ok()?;
    let mut replace = serde_json::Map::new();
    replace.insert(
        gomod.to_string_lossy().into_owned(),
        serde_json::Value::String(lowered_path.to_string_lossy().into_owned()),
    );
    let overlay = serde_json::json!({ "Replace": serde_json::Value::Object(replace) });
    let overlay_path = auto_dir.join("bhf_overlay.json");
    std::fs::write(&overlay_path, serde_json::to_vec(&overlay).ok()?).ok()?;
    Some(overlay_path)
}

/// Lower a go.mod's language requirement so it won't gate the local toolchain:
/// rewrite the `go MAJOR.MINOR…` directive to `go <local>` and drop any pinned
/// `toolchain …` line. Every other line is preserved verbatim.
fn lower_go_mod_directive(src: &str, local_minor: &str) -> String {
    let mut out = String::with_capacity(src.len() + 8);
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("toolchain ") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("go ") {
            if rest.trim_start().starts_with(|c: char| c.is_ascii_digit()) {
                out.push_str("go ");
                out.push_str(local_minor);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The path in a `go.mod`'s `module` line, which may be quoted, as that of
/// `gopkg.in/yaml.v3` is, and have a comment behind it.
fn module_path_of(go_mod: &str) -> Option<String> {
    let path = go_mod.lines().find_map(|line| {
        line.trim()
            .strip_prefix("module")?
            .strip_prefix([' ', '\t'])
    })?;
    let path = path.split("//").next().unwrap_or(path);
    let path = path.trim().trim_matches(['"', '`']);
    (!path.is_empty()).then(|| path.to_owned())
}

/// Walk up from the target file to the nearest `go.mod`; return (module root dir,
/// module path).
fn find_go_module(target_abs: &Path) -> Option<(PathBuf, String)> {
    let mut dir = target_abs.parent()?;
    loop {
        let gomod = dir.join("go.mod");
        if gomod.is_file() {
            let text = std::fs::read_to_string(&gomod).ok()?;
            return Some((dir.to_path_buf(), module_path_of(&text)?));
        }
        dir = dir.parent()?;
    }
}

/// Where in the harness dir a package outside every Go module is copied.
pub(crate) const LOOSE_PACKAGE_DIR: &str = "bhf_target";

/// What a copied `package main` is renamed to, so the harness can import it.
const LOOSE_MAIN_PACKAGE: &str = "bhftarget";

/// The module a target outside every Go module is built from: a copy of its
/// package dir in the harness dir, with a synthesized `go.mod`. The `replace`
/// that points the harness at a target module needs a dir holding a `go.mod`,
/// and the scanned tree is never edited. Returns (module root, module path).
///
/// A copy rather than a `-overlay`: `-cover` instruments the files on disk and
/// ignores an overlay's replacement `.go` files, and a `package main` has to be
/// renamed to be imported at all. Each copied `.go` file opens with a `//line`
/// directive naming the original, so a panic's frames and the coverage map
/// name the project's file and line, not the copy's.
fn loose_package_module(
    target_abs: &Path,
    auto_dir: &Path,
    package: &str,
) -> Result<(PathBuf, String), String> {
    // Plain (no Windows `\\?\` prefix), as the `//line` directives name it.
    let package_dir = crate::workdir::plain_canonical(
        target_abs
            .parent()
            .ok_or_else(|| "Go target source has no package directory".to_owned())?,
    );
    let package_dir = package_dir.as_path();
    let copy = auto_dir.join(LOOSE_PACKAGE_DIR);
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy)
        .map_err(|error| format!("create {}: {error}", copy.display()))?;
    let entries = std::fs::read_dir(package_dir)
        .map_err(|error| format!("read Go package '{}': {error}", package_dir.display()))?;
    let mut files: Vec<(PathBuf, Option<String>)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !path.is_file() || name.ends_with("_test.go") {
            continue;
        }
        let text = name
            .ends_with(".go")
            .then(|| std::fs::read_to_string(&path).ok())
            .flatten();
        files.push((path, text));
    }
    // A dir of `go run file.go` scripts: each file is a program with its own
    // `main`, and together they are no package at all. Only the target's
    // file is the target's program.
    let mains = files
        .iter()
        .filter(|(_, text)| text.as_deref().is_some_and(declares_main))
        .count();
    let target_file = target_abs.file_name();
    for (path, text) in &files {
        let dest = copy.join(path.file_name().unwrap_or_default());
        let copied = match text {
            Some(_) if package == "main" && mains > 1 && path.file_name() != target_file => {
                continue;
            }
            Some(text) => std::fs::write(&dest, loose_go_source(path, text, package == "main")),
            None => std::fs::copy(path, &dest).map(|_| ()),
        };
        copied
            .map_err(|error| format!("copy {} to {}: {error}", path.display(), dest.display()))?;
    }
    let module_path = format!("bhf.local/{}", module_path_element(package_dir));
    std::fs::write(
        copy.join("go.mod"),
        format!("module {module_path}\n\ngo 1.21\n"),
    )
    .map_err(|error| format!("write the target's go.mod: {error}"))?;
    Ok((copy, module_path))
}

/// A copied Go source: a `//line` directive naming `original`, then the
/// source, with `package main` and its `func main` renamed when `rename_main`
/// so the package can be imported. Every line keeps its number.
fn loose_go_source(original: &Path, text: &str, rename_main: bool) -> String {
    let mut out = format!("//line {}:1\n", original.display());
    let mut in_block_comment = false;
    let mut renamed_package = !rename_main;
    for line in text.split_inclusive('\n') {
        let rewritten = if in_block_comment || !rename_main {
            None
        } else if !renamed_package {
            renamed_package_clause(line).inspect(|_| renamed_package = true)
        } else {
            line.strip_prefix("func main(")
                .map(|rest| format!("func bhfProgramMain({rest}"))
        };
        if let Some((_, after)) = line.rsplit_once("/*") {
            in_block_comment = !after.contains("*/");
        } else if in_block_comment && line.contains("*/") {
            in_block_comment = false;
        }
        out.push_str(rewritten.as_deref().unwrap_or(line));
    }
    out
}

/// Whether a Go source declares a top-level `func main`.
fn declares_main(text: &str) -> bool {
    text.lines().any(|line| line.starts_with("func main("))
}

/// `line` with a `package main` clause renamed to [`LOOSE_MAIN_PACKAGE`],
/// or `None` when it is not the package clause.
fn renamed_package_clause(line: &str) -> Option<String> {
    let rest = line.strip_prefix("package")?;
    let name = rest.trim_start_matches([' ', '\t']);
    let after = name.strip_prefix("main")?;
    if after.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let indent = &rest[..rest.len() - name.len()];
    Some(format!("package{indent}{LOOSE_MAIN_PACKAGE}{after}"))
}

/// A module path element from a package dir's name: its ASCII letters,
/// digits, `-`, `_` and `~`, every other character a `-`.
fn module_path_element(package_dir: &Path) -> String {
    let name = package_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let element: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '~') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let element = element.trim_matches('-');
    if element.is_empty() {
        "pkg".to_owned()
    } else {
        element.to_owned()
    }
}

/// The module path the harness declares for ITSELF.
///
/// Go forbids importing `<M>/…/internal/x` from outside the tree rooted at that
/// `internal`'s parent, and it decides "outside" from the IMPORT PATH. A harness
/// module called `bhfharness` is therefore outside every project, so any
/// target whose package lives under an `internal/` was unreachable —
/// `use of internal package … not allowed`, 8 targets in three of the sweep's Go
/// repos, and `internal/` is where a great deal of real Go code lives.
///
/// Declaring the harness a child of the module under test satisfies the rule by
/// the same mechanism the project's own packages do. It changes nothing else:
/// the module is still built in its own directory with its own `replace` at the
/// real tree, and the name never resolves as a real import path.
fn harness_module_path(module_path: &str) -> String {
    let base = module_path.trim_end_matches('/');
    if base.is_empty() {
        return GO_HARNESS_DIR.to_owned();
    }
    format!("{base}/{GO_HARNESS_DIR}")
}

/// Where the module at `mod_root` has others from, for the go.mod of a harness, as Go
/// takes this from the main module only: its `replace` directives, and what the
/// workspace (`go.work`) that it is part of says. Not one for `module_path` itself.
fn other_modules(mod_root: &Path, module_path: &str) -> String {
    let canonical = |dir: &Path| crate::workdir::plain_canonical(dir);
    let in_dir = |dir: &Path, path: &str| canonical(&dir.join(path)).to_string_lossy().into_owned();
    let workspace = mod_root
        .ancestors()
        .find(|dir| dir.join("go.work").is_file())
        .map(|dir| {
            let used = go_mod_directives(&dir.join("go.work"))
                .into_iter()
                .filter(|(directive, words)| directive == "use" && !words.is_empty())
                .map(|(_, words)| in_dir(dir, &words[0]))
                .collect::<Vec<_>>();
            (dir.join("go.work"), used)
        })
        .filter(|(_, used)| {
            let root = canonical(mod_root);
            used.iter().any(|dir| canonical(Path::new(dir)) == root)
        });
    let (work, used) = workspace.unzip();
    let used = used.unwrap_or_default();

    let mut replaced: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    // The workspace has the last word.
    let files = work.into_iter().chain([mod_root.join("go.mod")]);
    for file in files.chain(used.iter().map(|dir| Path::new(dir).join("go.mod"))) {
        for (directive, words) in go_mod_directives(&file) {
            let Some(arrow) = words.iter().position(|word| word == "=>") else {
                continue;
            };
            let (old, mut new) = (words[..arrow].to_vec(), words[arrow + 1..].to_vec());
            let known = replaced.iter().any(|(known, _)| *known == old);
            if directive != "replace" || old.is_empty() || new.is_empty() || known {
                continue;
            }
            if new[0].starts_with('.') {
                new[0] = in_dir(file.parent().unwrap_or(mod_root), &new[0]);
            }
            replaced.push((old, new));
        }
    }
    for dir in used {
        let go_mod = std::fs::read_to_string(Path::new(&dir).join("go.mod")).unwrap_or_default();
        let name = module_path_of(&go_mod);
        if let Some(name) = name.filter(|name| !replaced.iter().any(|(old, _)| old[0] == *name)) {
            replaced.push((vec![name], vec![dir]));
        }
    }
    let quoted = |word: &String| serde_json::Value::from(word.as_str()).to_string();
    let line = |words: &[String]| words.iter().map(quoted).collect::<Vec<_>>().join(" ");
    replaced
        .iter()
        .filter(|(old, _)| old[0] != module_path)
        .map(|(old, new)| format!("\nreplace {} => {}\n", line(old), line(new)))
        .collect()
}

/// Take the `replace` directives out of the go.mod of the harness in `auto_dir`, which
/// was built, that name a directory it has no use for. A capsule has to ship each of
/// them, and cannot when one is outside the scanned tree. Go has written a `require`
/// for every module in use. Of a module for a Go before 1.17 it reads all that this one
/// requires, used or not.
fn drop_unneeded_directories(auto_dir: &Path) {
    let go_mod = auto_dir.join("go.mod");
    let Ok(text) = std::fs::read_to_string(&go_mod) else {
        return;
    };
    let directory_of = |words: &[String]| match words {
        [.., arrow, new] if arrow == "=>" => Some(auto_dir.join(new)),
        _ => None, // another module, with its version
    };
    let mut needed = std::collections::BTreeSet::new();
    let mut to_read = vec![go_mod.clone()];
    while let Some(file) = to_read.pop() {
        for (directive, words) in go_mod_directives(&file) {
            if directive != "require" || words.is_empty() || !needed.insert(words[0].clone()) {
                continue;
            }
            let replaced = go_mod_directives(&go_mod)
                .into_iter()
                .find_map(|(what, line)| {
                    (what == "replace" && line[0] == words[0]).then(|| directory_of(&line))?
                });
            let file = replaced.map(|dir| dir.join("go.mod"));
            to_read.extend(file.filter(|file| go_directive_minor(file) < 17));
        }
    }
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        let words = go_mod_words(line);
        let unneeded = matches!(&words[..], [replace, old, rest @ ..]
            if replace == "replace" && !needed.contains(old) && directory_of(rest).is_some());
        if !unneeded {
            kept.push_str(line);
        }
    }
    if kept != text {
        let _ = std::fs::write(&go_mod, kept);
    }
}

/// The N of `go 1.N` in a go.mod; one without it is for Go 1.16.
fn go_directive_minor(go_mod: &Path) -> u32 {
    let version = go_mod_directives(go_mod)
        .into_iter()
        .find(|(directive, _)| directive == "go");
    let minor = version.and_then(|(_, words)| words.first()?.split('.').nth(1)?.parse().ok());
    minor.unwrap_or(16)
}

/// The directives in a go.mod or go.work, each with its words, of a block too.
fn go_mod_directives(file: &Path) -> Vec<(String, Vec<String>)> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let mut block: Option<String> = None;
    let mut directives = Vec::new();
    for line in text.lines() {
        let mut words = go_mod_words(line);
        match &block {
            _ if words.is_empty() => {}
            Some(_) if words[0] == ")" => block = None,
            Some(directive) => directives.push((directive.clone(), words)),
            None if words.get(1).is_some_and(|word| word == "(") => block = Some(words.remove(0)),
            None => directives.push((words.remove(0), words)),
        }
    }
    directives
}

/// The words of a line of a go.mod, which can be quoted, without its comment.
fn go_mod_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() && !rest.starts_with("//") {
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '`'));
        let (word, after) = match quote {
            Some(quote) => rest[1..].split_once(quote).unwrap_or((&rest[1..], "")),
            None => rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len())),
        };
        words.push(if quote == Some('"') {
            word.replace("\\\\", "\\")
        } else {
            word.to_owned()
        });
        rest = after.trim_start();
    }
    words
}

/// Coverage scopes in preference order. The generated main package must be in
/// `-coverpkg` too: without it Go may link target coverage metadata but leave
/// runtime/coverage's counter mode invalid, so WriteCounters reports no edges.
/// The module-wide target pattern captures sibling calls; the exact package is
/// the fallback when unrelated packages make `{module}/...` unbuildable.
fn coverage_package_patterns(module_path: &str, import_path: &str) -> Vec<String> {
    let module = format!("{}/...", module_path.trim_end_matches('/'));
    let harness = harness_module_path(module_path);
    let mut patterns = vec![format!("{module},{harness}")];
    if module != import_path {
        patterns.push(format!("{import_path},{harness}"));
    }
    patterns
}

/// The placeholder version the harness `require`s the module under test at.
///
/// The `replace` beside it points at the real tree, so this version is never
/// resolved — but it must still SATISFY Go's rules, and semantic import
/// versioning makes one of them path-dependent: a module path ending `/vN`
/// (N >= 2) may only be required at a version starting `vN`. A hardcoded
/// `v0.0.0-incompatible` on such a path is not a bad guess, it is a `go.mod`
/// that does not parse — `go: errors parsing go.mod` before any build — and it
/// took EVERY target in the project with it. In the 500-project sweep that was
/// 51 targets across 9 of 40 Go projects: caddy, cli/cli, alist, etcd, moby,
/// traefik, bubbletea, 3x-ui and CLIProxyAPI.
///
/// `/v1` and an unsuffixed path keep the v0 pre-release spelling, which is what
/// Go wants for a module that has not adopted the suffix. A `gopkg.in` path has
/// its major version after a dot (`gopkg.in/yaml.v3`), and the same holds there.
fn placeholder_module_version(module_path: &str) -> String {
    let major = match module_path.strip_prefix("gopkg.in/") {
        Some(package) => package
            .trim_end_matches("-unstable")
            .rsplit_once(".v")
            .map(|(_, major)| major),
        None => module_path.rsplit_once("/v").map(|(_, major)| major),
    };
    match major.and_then(|major| major.parse::<u32>().ok()) {
        Some(major) if major >= 2 => format!("v{major}.0.0"),
        _ => "v0.0.0-incompatible".to_owned(),
    }
}

/// Import path of the target package = module path + the target dir relative to the
/// module root.
fn compute_import_path(module_path: &str, mod_root: &Path, target_abs: &Path) -> String {
    let Some(parent) = target_abs.parent() else {
        return module_path.to_owned();
    };
    match parent.strip_prefix(mod_root) {
        Ok(rel) if rel.as_os_str().is_empty() => module_path.to_owned(),
        Ok(rel) => format!(
            "{}/{}",
            module_path,
            rel.to_string_lossy().replace('\\', "/")
        ),
        Err(_) => module_path.to_owned(),
    }
}

/// A generated call body plus, under `--force`, what had to be synthesized for it.
struct GoCall {
    body: String,
    /// `Some(detail)` when at least one parameter or the receiver is a forced zero
    /// value rather than a decode of the fuzz bytes.
    forced_detail: Option<String>,
    /// Complete JSON values usable by the builtin mutation dictionary to seed
    /// structurally valid input for data-only parameter types.
    json_seed_tokens: Vec<String>,
    /// Complete starting inputs, including the length-prefixed byte argument
    /// when a data-only JSON argument follows it.
    structured_seed_inputs: Vec<String>,
    /// Where in the input each argument is, when that is all there is to its
    /// decoding.
    layout: Option<ArgLayout>,
}

/// How the harness obtains the receiver for a method target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GoReceiver {
    /// The line that binds `recv`.
    setup: String,
    /// How the call names it: `recv` when it is already a pointer, `(&recv)`
    /// otherwise — the addressable form is valid for BOTH a value and a pointer
    /// receiver.
    callee: String,
    /// `Some(detail)` only when the value was FABRICATED rather than constructed,
    /// so the report can floor a finding on it. A real constructor is not forced.
    forced: Option<String>,
    /// The constructor, when it has parameters: `r0`, `r1`, ... are decoded for it
    /// before `setup`.
    constructor: Option<GoFunc>,
}

/// The receiver for a method target, or `None` for a plain function.
///
/// Preferred: a sibling no-arg constructor (`func NewT() *T`), which is what a
/// human would write and is a REAL value, so a finding on it stands on its own.
/// That was previously impossible to spot — `go_parser::GoFunc` carried no result
/// type, so a constructor could not be told from any other no-arg function — and
/// every method target demanded `--force` instead. It was among the largest Go
/// blockers in the 500-project sweep.
///
/// Failing that, and only under force: the receiver's zero value, taken by
/// address. `(&r).M()` is valid for both a value and a pointer receiver when `r`
/// is addressable, and unlike a nil `*T` it does not panic the moment the method
/// touches a field.
///
/// Refused either way when the receiver type is not nameable from the harness
/// package: unexported (`*decoder` — inaccessible by Go's visibility rules, so the
/// method is uncallable from anywhere outside its package) or generic (`Tree[T]`
/// needs a type argument bhf cannot choose).
fn receiver_synthesis(
    func: &GoFunc,
    siblings: &[GoFunc],
    force: bool,
) -> Result<Option<GoReceiver>, String> {
    if !func.is_method {
        return Ok(None);
    }
    let raw = func.receiver_type.as_deref().unwrap_or("").trim();
    let bare = raw.trim_start_matches('*').trim();
    let nameable = !bare.is_empty()
        && !bare.contains('[')
        && !bare.contains('.')
        && bare.starts_with(|c: char| c.is_ascii_uppercase());
    if !nameable {
        return Err(format!(
            "Go receiver type `{raw}` of method `{}` is not nameable from the \
             harness package (unexported or generic); skipped cleanly",
            func.name
        ));
    }

    if let Some(ctor) = find_go_constructor(func, bare, siblings) {
        let results = target_rank::go_rank::result_types(ctor);
        let makes_pointer = results[0].starts_with('*');
        let args: Vec<_> = (0..ctor.params.len()).map(|i| format!("r{i}")).collect();
        let make = format!("tgt.{}({})", ctor.name, args.join(", "));
        // It can refuse the input that it is given.
        let refused = match (results.len() > 1, makes_pointer) {
            (true, true) => "err != nil || recv == nil",
            (true, false) => "err != nil",
            (false, true) if !args.is_empty() => "recv == nil",
            _ => "",
        };
        let names = if results.len() > 1 {
            "recv, err"
        } else {
            "recv"
        };
        let mut setup = format!("\t{names} := {make}\n");
        if !refused.is_empty() {
            setup.push_str(&format!("\tif {refused} {{\n\t\treturn\n\t}}\n"));
        }
        return Ok(Some(GoReceiver {
            setup,
            // A `*T` constructor already yields a pointer; a `T` one needs its
            // address so a pointer-receiver method is still callable.
            callee: if makes_pointer {
                "recv".to_owned()
            } else {
                "(&recv)".to_owned()
            },
            forced: None,
            constructor: (!ctor.params.is_empty()).then(|| ctor.clone()),
        }));
    }

    // A public feeder followed by a zero-argument terminal is a real stateful
    // construction path. The addressable zero value is initialized through the
    // type's own API before the target call, so unlike an arbitrary `--force`
    // receiver it is not labeled synthetic. Cobra's `Command.SetArgs -> Execute`
    // is the canonical example and matches an expert harness's sequence.
    if target_rank::go_rank::find_stateful_byte_feeder(func, siblings).is_some() {
        return Ok(Some(GoReceiver {
            setup: format!("\tvar recv tgt.{bare}\n"),
            callee: "(&recv)".to_owned(),
            forced: None,
            constructor: None,
        }));
    }

    if !force {
        return Err(format!(
            "Go method `{}` needs a receiver value and its type `{bare}` has no constructor \
             that bhf can call; pass --force to call it on a zero-valued receiver (skipped cleanly)",
            func.name
        ));
    }
    Ok(Some(GoReceiver {
        setup: format!("\tvar recv tgt.{bare}\n"),
        callee: "(&recv)".to_owned(),
        forced: Some(format!("receiver tgt.{bare}")),
        constructor: None,
    }))
}

/// The sibling constructor of `bare` ([`target_rank::go_rank::is_constructor_of`]) to
/// make the receiver of `func` with, one that bhf has a value for each parameter of. For
/// a method that has no data of its own one that takes some goes first, and for a method
/// that a sibling feeds it is one without parameters. Of several it is the one with the
/// fewest: what the size in `NewReaderSize(r, size)` can be, `NewReader(r)` knows.
fn find_go_constructor<'a>(
    func: &'a GoFunc,
    bare: &str,
    siblings: &'a [GoFunc],
) -> Option<&'a GoFunc> {
    let is_fed = target_rank::go_rank::find_stateful_byte_feeder(func, siblings).is_some();
    let drivable = |ctor: &&GoFunc| {
        (0..ctor.params.len()).all(|i| !is_fed && go_param_reads(ctor, i).is_some())
    };
    let parameters = |ctor: &&GoFunc| ctor.params.len();
    let any = siblings
        .iter()
        .filter(|f| target_rank::go_rank::is_constructor_of(f, bare));
    target_rank::go_rank::data_constructors(func, siblings)
        .filter(drivable)
        .min_by_key(parameters)
        .or_else(|| any.filter(drivable).min_by_key(parameters))
}

/// The statement that calls the target. One that takes the next piece of the data its
/// receiver was made of is called until it says that there is none, by its error or
/// its `bool`, or for a while: the first piece alone is the first line of a file.
fn call_statement(func: &GoFunc, call: &str, until_the_end: bool) -> String {
    if !until_the_end {
        return format!("\t{call}\n");
    }
    let results = target_rank::go_rank::result_types(func);
    let others = "_, ".repeat(results.len().saturating_sub(1));
    let step = match results.last() {
        Some(&"error") => format!("if {others}err := {call}; err != nil {{\n\t\t\tbreak\n\t\t}}"),
        Some(&"bool") => format!("if {others}more := {call}; !more {{\n\t\t\tbreak\n\t\t}}"),
        _ => call.to_owned(),
    };
    format!("\tfor step := 0; step < {MOST_STEPS}; step++ {{\n\t\t{step}\n\t}}\n")
}

/// How often a target that reads on is called for one input.
const MOST_STEPS: usize = 256;

/// Build the decode lines + the call statement for the target's params. Returns an
/// error (clean skip) if a required parameter type can't be synthesized.
#[cfg(test)]
fn generate_call(
    func: &GoFunc,
    receiver: Option<&GoReceiver>,
    state_feeder: Option<&GoFunc>,
    force: bool,
) -> Result<GoCall, String> {
    generate_call_with_data_types(func, receiver, state_feeder, &[], &[], force)
}

fn generate_call_with_data_types(
    func: &GoFunc,
    receiver: Option<&GoReceiver>,
    state_feeder: Option<&GoFunc>,
    data_types: &[GoDataType],
    methods: &[GoFunc],
    force: bool,
) -> Result<GoCall, String> {
    let n = func.params.len();
    let constructor = receiver.and_then(|receiver| receiver.constructor.as_ref());
    let paired_json = !force
        && constructor.is_none()
        && n == 2
        && func.params[0].ty.trim() == "[]byte"
        && !func.params[1].ty.trim().starts_with('*')
        && go_param_reads(func, 1).is_none();
    // All that is decoded: for the receiver's constructor, then for the target.
    let constructors = constructor.map_or(0, |ctor| ctor.params.len());
    let params: Vec<(&GoFunc, usize, String)> = constructor
        .into_iter()
        .flat_map(|ctor| (0..constructors).map(move |i| (ctor, i, format!("r{i}"))))
        .chain((0..n).map(|i| (func, i, format!("a{i}"))))
        .collect();
    // One data parameter takes all that the others leave, so that a file of the
    // target's format is an input as it is, or behind the few bytes of the others.
    // It is decoded after them.
    let takes_rest = if paired_json {
        None
    } else {
        (0..params.len())
            .filter(|&at| go_param_reads(params[at].0, params[at].1) == Some(Reads::Data))
            .max_by_key(|&at| {
                let rank = document_rank(&params[at].0.params[params[at].1].ty);
                // What a method takes itself goes before what names its receiver.
                (at >= constructors && rank > 1, rank, at)
            })
    };
    // One that has a place to write to and else no parameter gets nothing of the input.
    let reads_nothing =
        |(of, i, _): &(&GoFunc, usize, String)| go_param_reads(of, *i) == Some(Reads::Nothing);
    if !force && state_feeder.is_none() && params.iter().all(reads_nothing) {
        let types = params.iter().map(|(of, i, _)| of.params[*i].ty.trim());
        if let Some(ty) = types.into_iter().find(|ty| ty.ends_with(".Writer")) {
            return Err(format!("unsupported Go parameter type `{ty}` (skipped)"));
        }
    }
    if !force && takes_rest.is_none() && target_rank::go_rank::is_read(func) {
        return Err(format!(
            "Go method `{}` only fills a buffer, and no constructor of its receiver's type takes \
             data for it (skipped)",
            func.name
        ));
    }
    // A document that is JSON comes first, so that a file is an input as it is, and the
    // numbers are behind it.
    let has_numbers =
        (params.iter()).any(|(of, i, _)| matches!(go_param_reads(of, *i), Some(Reads::Number(_))));
    let mut json_lines = String::new();
    let mut size_lines = String::new();
    let mut rest_line = String::new();
    let mut steps = Vec::new();
    let mut rest_steps = Vec::new();
    let mut has_layout = state_feeder.is_none();
    let mut lines = String::new();
    let mut args = Vec::new();
    let mut forced: Vec<String> = Vec::new();
    let mut json_seed_tokens = Vec::new();
    let mut structured_seed_inputs = Vec::new();
    if let Some(receiver) = receiver {
        if constructor.is_none() {
            lines.push_str(&receiver.setup);
        }
        if let Some(detail) = &receiver.forced {
            forced.push(detail.clone());
        }
    }
    if let Some(feeder) = state_feeder {
        let receiver = receiver.ok_or_else(|| {
            format!(
                "Go state feeder `{}` requires a receiver for `{}`",
                feeder.name, func.name
            )
        })?;
        let input = decode_for_param(feeder, 0, true).ok_or_else(|| {
            format!(
                "unsupported Go state-feeder parameter type `{}` (skipped)",
                feeder.params[0].ty
            )
        })?;
        lines.push_str(&format!("\tstateInput := {input}\n"));
        lines.push_str(&format!(
            "\t{}.{}(stateInput)\n",
            receiver.callee, feeder.name
        ));
    }
    for (at, (of, i, var)) in params.iter().enumerate() {
        let (i, p) = (*i, &of.params[*i]);
        let call = if at < constructors {
            "constructor"
        } else {
            "target"
        };
        let last = takes_rest == Some(at);
        if is_size_of_reader(of, i) {
            size_lines.push_str(&format!(
                "\t{var} := {}({}{}.Size())\n",
                p.ty.trim(),
                &var[..1],
                i - 1
            ));
            steps.push(layout_step(call, p, i, Some(Reads::Nothing)));
            if at >= constructors {
                args.push(var.clone());
            }
            continue;
        }
        let expr = match decode_for_param(of, i, last) {
            Some(expr) if last => expr,
            Some(expr) => {
                let is_small = at < constructors || target_rank::go_rank::is_read(of);
                let (expr, reads) = match go_param_reads(of, i) {
                    Some(Reads::Number(_)) if is_small => {
                        (of_a_byte(&expr), Some(Reads::Number(1)))
                    }
                    reads => (expr, reads),
                };
                steps.push(layout_step(call, p, i, reads));
                expr
            }
            None if !force
                && harness_visible_go_type(&p.ty).is_some()
                && is_plain_json_parameter(&p.ty, data_types, methods, &mut Vec::new()) =>
            {
                let visible_type = harness_visible_go_type(&p.ty).expect("checked above");
                if takes_rest.is_some() {
                    // The document is another one's. This is where the target puts what it
                    // reads there (`Decode(cfg *Config)`), or options: an empty one.
                    lines.push_str(&match visible_type.strip_prefix('*') {
                        Some(pointee) => format!("\ta{i} := new({pointee})\n"),
                        None if visible_type.starts_with("map[") => {
                            format!("\ta{i} := {visible_type}{{}}\n")
                        }
                        None => format!("\tvar a{i} {visible_type}\n"),
                    });
                    steps.push(layout_step(call, p, i, Some(Reads::Nothing)));
                    args.push(format!("a{i}"));
                    continue;
                }
                has_layout = false;
                let json_example = go_json_example(&p.ty, data_types, &mut Vec::new())
                    .ok_or_else(|| format!("cannot construct JSON seed for Go type `{}`", p.ty))?;
                let paired_bytes = paired_json && i == 1;
                let refused = if visible_type.starts_with('*') || visible_type.starts_with("map[") {
                    // `null`, which is no nil pointer or map of the target's making.
                    format!("err != nil || a{i} == nil")
                } else {
                    "err != nil".to_owned()
                };
                let before = json_lines.is_empty();
                let reads = if paired_bytes {
                    format!("err := json.Unmarshal(c.rest(), &a{i})")
                } else if !has_numbers {
                    format!("err := json.Unmarshal(data, &a{i})")
                } else if before {
                    json_lines.push_str("\tdoc := json.NewDecoder(bytes.NewReader(data))\n");
                    format!("err := doc.Decode(&a{i})")
                } else {
                    format!("err := json.Unmarshal(data[:c.p], &a{i})")
                };
                let into = if paired_bytes {
                    &mut lines
                } else {
                    &mut json_lines
                };
                into.push_str(&format!(
                    "\tvar a{i} {visible_type}\n\tif {reads}; {refused} {{ return }}\n"
                ));
                if has_numbers && before && !paired_bytes {
                    json_lines.push_str("\tc.p = int(doc.InputOffset())\n");
                }
                args.push(format!("a{i}"));
                let example = json_example.to_string();
                if paired_bytes {
                    // The first byte sizes c.bytesField(), then the remaining
                    // bytes form an independent JSON document. A seed that
                    // repeats a short JSON example in both slots lets parser
                    // targets exercise their raw bytes and option fields.
                    if example.len() <= 127 {
                        structured_seed_inputs.push(format!(
                            "{}{}{}",
                            char::from(example.len() as u8),
                            example,
                            example
                        ));
                    }
                    structured_seed_inputs.push(format!("\x01A{example}"));
                } else {
                    structured_seed_inputs.push(example.clone());
                }
                json_seed_tokens.push(example);
                continue;
            }
            None if force => {
                // No decoder for this type. The Go zero value exists for EVERY type,
                // so declaring one always compiles as long as the type is nameable
                // from the harness package — which is the only thing that can fail.
                let ty = harness_visible_go_type(&p.ty).ok_or_else(|| {
                    format!(
                        "forced: Go parameter type `{}` is not nameable from the harness \
                         package (unexported, generic, variadic or an inline literal); \
                         skipped cleanly",
                        p.ty
                    )
                })?;
                lines.push_str(&format!("\tvar z{i} {ty}\n"));
                forced.push(format!("{} {}", p.name, p.ty));
                steps.push(layout_step(call, p, i, Some(Reads::Nothing)));
                format!("z{i}")
            }
            None => {
                return Err(format!(
                    "unsupported Go parameter type `{}` (skipped)",
                    p.ty
                ))
            }
        };
        let line = format!("\t{var} := {expr}\n");
        if last {
            rest_line = line;
            let mut step = empty_layout_param(call, p, i);
            step.input = "remainder".to_owned();
            step.decoder = if target_rank::go_rank::is_byte_stream(&p.ty) {
                "input_stream"
            } else {
                "input_buffer"
            }
            .to_owned();
            step.static_decode = true;
            rest_steps = vec![
                LayoutStep::Remainder {
                    call: call.to_owned(),
                    sized: false,
                },
                LayoutStep::Param(step),
            ];
        } else {
            lines.push_str(&line);
        }
        if at >= constructors {
            args.push(var.clone());
        }
    }
    lines.insert_str(0, &json_lines);
    lines.push_str(&rest_line);
    lines.push_str(&size_lines);
    steps.extend(rest_steps);
    if let (Some(receiver), Some(_)) = (receiver, constructor) {
        lines.push_str(&receiver.setup);
    }
    for (order, step) in steps
        .iter_mut()
        .filter_map(|step| match step {
            LayoutStep::Param(param) => Some(param),
            _ => None,
        })
        .enumerate()
    {
        step.order = order;
    }
    let callee = match receiver {
        Some(receiver) => format!("{}.{}", receiver.callee, func.name),
        None => format!("tgt.{}", func.name),
    };
    let has_its_data_already = takes_rest.is_some_and(|at| at < constructors);
    lines.push_str("\tbhfMarkTargetEntry()\n");
    lines.push_str(&call_statement(
        func,
        &format!("{callee}({})", args.join(", ")),
        has_its_data_already && target_rank::go_rank::reads_on(func),
    ));
    Ok(GoCall {
        body: lines,
        forced_detail: (!forced.is_empty())
            .then(|| format!("go: synthesized zero value for {}", forced.join(", "))),
        json_seed_tokens,
        structured_seed_inputs,
        layout: has_layout.then(|| ArgLayout::new("go", "direct", steps)),
    })
}

/// How likely a parameter with data is what the function reads, and not a name or an
/// option: `Parse(src []byte, filename string)`.
fn document_rank(ty: &str) -> u8 {
    match ty.trim() {
        "[]byte" => 4,
        // As often where the function writes to: `Render(dst *bytes.Buffer, page string)`.
        "*bytes.Buffer" => 0,
        stream if target_rank::go_rank::is_byte_stream(stream) => 4,
        "string" | "[]rune" => 3,
        "[]string" => 2,
        _ => 1,
    }
}

/// What a parameter's decode reads of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Nothing: the harness has a value for it.
    Nothing,
    /// A number, of this many bytes.
    Number(u32),
    /// Bytes: all that is left, or as many as a length before them says.
    Data,
}

/// What the parameter at `index` reads; `None` for a type that has no decoder
/// ([`decode_for_param`]).
fn go_param_reads(func: &GoFunc, index: usize) -> Option<Reads> {
    if is_size_of_reader(func, index) {
        return Some(Reads::Nothing);
    }
    let expr = decode_for_param(func, index, true)?;
    Some(if expr.contains("c.rest()") {
        Reads::Data
    } else if expr.contains("c.u8()") {
        Reads::Number(1)
    } else if expr.contains("c.i64()") || expr.contains("c.f64()") {
        Reads::Number(8)
    } else {
        Reads::Nothing
    })
}

/// Whether the parameter at `index` says how much there is in the `io.ReaderAt` before
/// it, which has no end of its own: `zip.NewReader(r io.ReaderAt, size int64)`.
fn is_size_of_reader(func: &GoFunc, index: usize) -> bool {
    let of_a_reader = index > 0 && func.params[index - 1].ty.trim() == "io.ReaderAt";
    let Some(param) = func.params.get(index) else {
        return false;
    };
    let name = param.name.to_ascii_lowercase();
    of_a_reader
        && matches!(param.ty.trim(), "int" | "int64")
        && (matches!(name.as_str(), "" | "_" | "n" | "sz")
            || name.contains("size")
            || name.contains("len"))
}

/// `expr`, which decodes a number, for the constructor of a receiver or for a place to
/// read at. It is a size, a depth or a version there, that the program chooses: of
/// eight bytes, nearly all are refused, or have the constructor ask for more memory
/// than there is.
fn of_a_byte(expr: &str) -> String {
    match expr {
        "c.i64()" => "int64(c.u8())".to_owned(),
        "c.f64()" => "float64(c.u8())".to_owned(),
        _ => expr
            .replace("c.i64()", "c.u8()")
            .replace("c.f64()", "c.u8()"),
    }
}

/// The layout step of a parameter that does not take the rest of the input.
fn layout_step(call: &str, param: &GoParam, index: usize, reads: Option<Reads>) -> LayoutStep {
    let mut step = empty_layout_param(call, param, index);
    let kind = match param.ty.trim() {
        "bool" => "bool",
        "byte" | "uint8" => "u8",
        "int8" => "i8",
        "int16" => "i16",
        "rune" | "int32" => "i32",
        "int" | "int64" => "i64",
        "uint16" => "u16",
        "uint32" => "u32",
        "uint" | "uint64" | "uintptr" => "u64",
        "float32" => "f32",
        "float64" => "f64",
        _ => "",
    };
    match reads {
        Some(Reads::Number(width)) => {
            let kind = if width == 1 && kind != "bool" {
                "u8"
            } else {
                kind
            };
            step.input = "cursor".to_owned();
            step.decoder = "scalar".to_owned();
            step.width = Some(width);
            step.endianness = Some("little".to_owned());
            step.value_kind = Some(kind.to_owned());
            if kind.starts_with('f') {
                // Its bits, which no `bhf_decode.h` function reads so.
                step.cursor_bytes = Some(u64::from(width));
                step.note = Some("the bits of the number, as math.Float64frombits".to_owned());
            } else {
                step.primitive = Some(if width == 1 { "bhf_u8" } else { "bhf_i64" }.to_owned());
                step.low_bit = kind == "bool";
                step.static_decode = true;
            }
        }
        Some(Reads::Data) => {
            step.input = "cursor".to_owned();
            step.decoder = "length_prefixed_string".to_owned();
            step.length_prefix_bytes = Some(1);
            step.note = Some("its length has one byte, or two from 128 on".to_owned());
        }
        Some(Reads::Nothing) | None => {
            step.input = "none".to_owned();
            step.decoder = "other".to_owned();
        }
    }
    LayoutStep::Param(step)
}

fn empty_layout_param(call: &str, param: &GoParam, index: usize) -> ParamLayout {
    ParamLayout {
        call: call.to_owned(),
        role: "param".to_owned(),
        index,
        name: param.name.clone(),
        ty: param.ty.clone(),
        order: 0,
        input: String::new(),
        decoder: String::new(),
        primitive: None,
        width: None,
        endianness: None,
        value_kind: None,
        via_uint32: false,
        low_bit: false,
        lo: None,
        hi: None,
        members: Vec::new(),
        length_prefix_bytes: None,
        max_len: None,
        format_neutralized: false,
        nul_terminated: false,
        fixed_value: None,
        copied: None,
        paired_with: None,
        cursor_bytes: None,
        static_decode: false,
        note: None,
    }
}

fn append_json_seed_dictionary(output_dir: &Path, tokens: &[String]) -> std::io::Result<()> {
    if tokens.is_empty() {
        return Ok(());
    }
    let path = output_dir.join("dictionary.txt");
    let mut contents = std::fs::read_to_string(&path).unwrap_or_default();
    for token in tokens {
        let escaped = escape_afl_dictionary_token(token.as_bytes());
        let entry = format!("\"{escaped}\"\n");
        if !contents.lines().any(|line| line.trim() == entry.trim()) {
            if !contents.is_empty() && !contents.ends_with('\n') {
                contents.push('\n');
            }
            contents.push_str(&entry);
        }
    }
    std::fs::write(path, contents)
}

const STRUCTURED_SEEDS_FILE: &str = "structured-seeds.json";
const MAX_STRUCTURED_SEEDS_BYTES: u64 = 64 * 1024;
const MAX_STRUCTURED_SEEDS: usize = 16;

fn write_structured_seed_inputs(output_dir: &Path, tokens: &[String]) -> std::io::Result<()> {
    let path = output_dir.join(STRUCTURED_SEEDS_FILE);
    if tokens.is_empty() {
        if let Err(error) = std::fs::remove_file(path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error);
            }
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(tokens).map_err(std::io::Error::other)?;
    if tokens.len() > MAX_STRUCTURED_SEEDS || bytes.len() as u64 > MAX_STRUCTURED_SEEDS_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "generated structured seeds exceed the input budget",
        ));
    }
    std::fs::write(path, bytes)
}

/// Start from complete JSON documents. Dictionary tokens alone are only used
/// during mutation, so they cannot establish reachability for a Go data type.
pub(crate) fn load_structured_seed_inputs(output_dir: &Path) -> Result<Vec<Vec<u8>>, String> {
    let path = output_dir.join(STRUCTURED_SEEDS_FILE);
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("read '{}': {error}", path.display())),
    };
    if !metadata.is_file() || metadata.len() > MAX_STRUCTURED_SEEDS_BYTES {
        return Err(format!(
            "structured seed file '{}' exceeds its budget",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .map_err(|error| format!("read '{}': {error}", path.display()))?
        .take(MAX_STRUCTURED_SEEDS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read '{}': {error}", path.display()))?;
    if bytes.len() as u64 > MAX_STRUCTURED_SEEDS_BYTES {
        return Err(format!(
            "structured seed file '{}' exceeds its budget",
            path.display()
        ));
    }
    let tokens: Vec<String> = serde_json::from_slice(&bytes)
        .map_err(|error| format!("parse '{}': {error}", path.display()))?;
    if tokens.len() > MAX_STRUCTURED_SEEDS {
        return Err(format!(
            "structured seed file '{}' has too many inputs",
            path.display()
        ));
    }
    Ok(tokens.into_iter().map(String::into_bytes).collect())
}

fn escape_afl_dictionary_token(token: &[u8]) -> String {
    crate::generate_harness::escape_afl_dictionary_token(token)
}

fn is_plain_json_parameter(
    ty: &str,
    types: &[GoDataType],
    methods: &[GoFunc],
    visiting: &mut Vec<String>,
) -> bool {
    let ty = ty.trim();
    if matches!(
        ty,
        "bool"
            | "string"
            | "byte"
            | "uint8"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "rune"
            | "uint"
            | "uint16"
            | "uint32"
            | "uint64"
            | "float32"
            | "float64"
    ) {
        return true;
    }
    if let Some(inner) = ty.strip_prefix('*') {
        return is_plain_json_parameter(inner, types, methods, visiting);
    }
    if let Some(inner) = ty.strip_prefix("[]") {
        return is_plain_json_parameter(inner, types, methods, visiting);
    }
    if ty.starts_with('[') {
        let Some(close) = ty.find(']') else {
            return false;
        };
        let size = &ty[1..close];
        if size.is_empty()
            || !size.chars().all(|c| c.is_ascii_digit())
            || size.parse::<usize>().ok().is_none_or(|count| count > 1024)
        {
            return false;
        }
        return is_plain_json_parameter(ty[close + 1..].trim(), types, methods, visiting);
    }
    if let Some(rest) = ty.strip_prefix("map[") {
        let Some(close) = rest.find(']') else {
            return false;
        };
        let key = rest[..close].trim();
        return key == "string"
            && is_plain_json_parameter(rest[close + 1..].trim(), types, methods, visiting);
    }
    if ty.contains('.') || ty.contains('[') || ty.contains(']') {
        return false;
    }
    let matches: Vec<_> = types
        .iter()
        .filter(|candidate| candidate.name == ty)
        .collect();
    if matches.len() != 1 {
        return false;
    }
    let definition = matches[0];
    if visiting.iter().any(|seen| seen == ty) {
        return true;
    }
    // A method-bearing type can carry custom decoding or lifecycle invariants
    // that syntax alone cannot establish as safe. Keep this first slice to
    // passive data records, including nested records.
    if methods.iter().any(|method| {
        method.is_method
            && method
                .receiver_type
                .as_deref()
                .unwrap_or_default()
                .trim_start_matches('*')
                == ty
    }) {
        return false;
    }
    let Some(fields) = definition.fields.as_ref() else {
        return false;
    };
    if fields.is_empty() || fields.iter().any(|field| !field.is_exported) {
        return false;
    }
    visiting.push(ty.to_owned());
    let safe = fields
        .iter()
        .all(|field| is_plain_json_parameter(&field.ty, types, methods, visiting));
    visiting.pop();
    safe
}

fn go_json_example(
    ty: &str,
    types: &[GoDataType],
    visiting: &mut Vec<String>,
) -> Option<serde_json::Value> {
    let ty = ty.trim();
    Some(match ty {
        "bool" => serde_json::Value::Bool(true),
        "string" => serde_json::Value::String("A".to_owned()),
        "byte" | "uint8" => serde_json::Value::from(65),
        "int" | "int8" | "int16" | "int32" | "int64" | "rune" | "uint" | "uint16" | "uint32"
        | "uint64" => serde_json::Value::from(1),
        "float32" | "float64" => serde_json::json!(1.0),
        _ if ty.starts_with("*") => go_json_example(&ty[1..], types, visiting)?,
        _ if ty.starts_with("[]") => {
            let inner = &ty[2..];
            if matches!(inner, "byte" | "uint8") {
                serde_json::Value::String("QQ==".to_owned())
            } else {
                serde_json::Value::Array(vec![go_json_example(inner, types, visiting)?])
            }
        }
        _ if ty.starts_with('[') => {
            let close = ty.find(']')?;
            let inner = ty[close + 1..].trim();
            serde_json::Value::Array(vec![go_json_example(inner, types, visiting)?])
        }
        _ if ty.starts_with("map[") => {
            let close = ty.find(']')?;
            let inner = ty[close + 1..].trim();
            let mut object = serde_json::Map::new();
            object.insert("k".to_owned(), go_json_example(inner, types, visiting)?);
            serde_json::Value::Object(object)
        }
        _ => {
            let matching: Vec<_> = types
                .iter()
                .filter(|candidate| candidate.name == ty)
                .collect();
            if matching.len() != 1 || visiting.iter().any(|seen| seen == ty) {
                return Some(serde_json::Value::Null);
            }
            let fields = matching[0].fields.as_ref()?;
            visiting.push(ty.to_owned());
            let mut object = serde_json::Map::new();
            for field in fields {
                object.insert(
                    field.json_name.clone(),
                    go_json_example(&field.ty, types, visiting)?,
                );
            }
            visiting.pop();
            serde_json::Value::Object(object)
        }
    })
}

/// Go's predeclared type names — usable in the harness package unqualified.
const GO_PREDECLARED_TYPES: &[&str] = &[
    "any",
    "bool",
    "byte",
    "complex64",
    "complex128",
    "error",
    "float32",
    "float64",
    "int",
    "int8",
    "int16",
    "int32",
    "int64",
    "rune",
    "string",
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "uintptr",
];

/// Type-syntax keywords that carry no package scope.
const GO_TYPE_KEYWORDS: &[&str] = &["chan", "map", "struct", "interface", "func"];

/// The packages the generated harness already imports, so a qualified type naming
/// one of them resolves without touching the import block.
const GO_HARNESS_IMPORTS: &[&str] = &[
    "bufio", "bytes", "fmt", "io", "math", "os", "strings", "syscall",
];

/// Rewrite a Go type spelling from the TARGET package into one valid in the
/// harness package, where the target is imported as `tgt`. `None` when the
/// spelling names something the harness cannot reach.
///
/// A bare exported name is the target's own type, so it gains the `tgt.` qualifier
/// (`[]Record` -> `[]tgt.Record`); a predeclared name and a qualifier naming a
/// package the harness already imports are kept. Everything else is refused rather
/// than guessed: an unexported name is inaccessible by Go's visibility rules, a
/// foreign qualifier would need an import path only the type-checker knows, a
/// generic instantiation needs a type argument, and an inline `struct{...}` /
/// `func(...)` literal contains FIELD and PARAMETER names this identifier walk
/// would happily mistake for types.
fn harness_visible_go_type(ty: &str) -> Option<String> {
    let t = ty.trim();
    if t.is_empty()
        || t.starts_with("...")
        || t.contains("struct{")
        || t.contains("struct {")
        || t.contains("func(")
        || t.contains("func (")
    {
        return None;
    }
    // `interface{}` is the only interface literal with no method names in it.
    let scan = t.replace("interface{}", "any");
    if scan.contains("interface{") {
        return None;
    }
    let bytes = scan.as_bytes();
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if !(ch.is_ascii_alphabetic() || ch == '_') {
            out.push(ch);
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = bytes[i] as char;
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                i += 1;
            } else {
                break;
            }
        }
        let word = &scan[start..i];
        if GO_PREDECLARED_TYPES.contains(&word) || GO_TYPE_KEYWORDS.contains(&word) {
            // `map[K]V` / `chan T` keep their brackets; only a NAMED type followed by
            // `[` is a generic instantiation.
            out.push_str(word);
            continue;
        }
        // A generic instantiation (`Tree[T]`) needs a type argument we cannot choose.
        if scan[i..].starts_with('[') {
            return None;
        }
        if let Some((pkg, name)) = word.split_once('.') {
            if !GO_HARNESS_IMPORTS.contains(&pkg)
                || !name.starts_with(|c: char| c.is_ascii_uppercase())
            {
                return None;
            }
            out.push_str(word);
            continue;
        }
        if !word.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        out.push_str("tgt.");
        out.push_str(word);
    }
    Some(out)
}

/// Map a Go parameter type to a decode expression over the cursor `c`. `None` for
/// an unsupported type (struct/map/pointer/interface/slice-of-other).
fn decode_for_type(ty: &str, last: bool) -> Option<String> {
    let t = ty.trim();
    // All that is left for the parameter that takes the rest, and else as many bytes
    // as the length before them says.
    let data = if last { "c.rest()" } else { "c.bytesField()" };
    Some(match t {
        "[]byte" => data.to_owned(),
        "string" => format!("string({data})"),
        "[]rune" => format!("[]rune(string({data}))"),
        // Command/state-machine argument vectors use NUL as an unambiguous
        // separator, matching the expert Cobra harness and preserving arbitrary
        // spaces inside individual arguments.
        "[]string" => format!("bhfArgs({data})"),
        "io.Reader" => format!("bytes.NewReader({data})"),
        "io.ReadCloser" => format!("io.NopCloser(bytes.NewReader({data}))"),
        "*strings.Reader" => format!("strings.NewReader(string({data}))"),
        "*bytes.Buffer" => format!("bytes.NewBuffer({data})"),
        "*bufio.Reader" => format!("bufio.NewReader(bytes.NewReader({data}))"),
        "*bufio.Scanner" => format!("bufio.NewScanner(bytes.NewReader({data}))"),
        // The interfaces that a reader over bytes is as well.
        stream if target_rank::go_rank::is_byte_stream(stream) => {
            format!("bytes.NewReader({data})")
        }
        // Where the target writes to is no input.
        "io.Writer" => "io.Discard".to_owned(),
        "*bufio.Writer" => "bufio.NewWriter(io.Discard)".to_owned(),
        "bool" => "(c.u8()&1 == 1)".to_owned(),
        "byte" | "uint8" => "c.u8()".to_owned(),
        "rune" | "int32" => "int32(c.i64())".to_owned(),
        "int" => "int(c.i64())".to_owned(),
        "int8" => "int8(c.i64())".to_owned(),
        "int16" => "int16(c.i64())".to_owned(),
        "int64" => "c.i64()".to_owned(),
        "uint" => "uint(c.i64())".to_owned(),
        "uint16" => "uint16(c.i64())".to_owned(),
        "uint32" => "uint32(c.i64())".to_owned(),
        "uint64" => "uint64(c.i64())".to_owned(),
        "uintptr" => "uintptr(c.i64())".to_owned(),
        "float32" => "float32(c.f64())".to_owned(),
        "float64" => "c.f64()".to_owned(),
        // An `interface{}`/`any` parameter is the canonical unmarshal out-target
        // (`Unmarshal(data []byte, v interface{})`, `Decode(v interface{})`): pass a
        // fresh `*interface{}` so the decoder populates it and the parser is fuzzed
        // deeply. A value-input `interface{}` accepts it too (interface{} holds any
        // value); an unchecked type assertion on our synthesized value panics with
        // "interface conversion", which the finding classifier treats as our-fault.
        "interface{}" | "any" => "new(interface{})".to_owned(),
        // Call context, not fuzz input. `context.Background()` is what every
        // real caller passes; a nil context panics the moment the callee touches
        // Done()/Err(), which would be bhf's fault rather than a finding.
        "context.Context" => "c.ctx()".to_owned(),
        _ => return None,
    })
}

/// Decode with enough call-site context to distinguish parser output slots from
/// arbitrary `interface{}` values. An expert passes a pointer for
/// `Unmarshal(data, out)` but attacker-controlled bytes for registry/value APIs;
/// treating every interface as an output pointer made shallow setters look more
/// harnessable than they really were.
fn decode_for_param(func: &GoFunc, index: usize, last: bool) -> Option<String> {
    let param = func.params.get(index)?;
    let ty = param.ty.trim();
    if index == 0 && target_rank::go_rank::is_read(func) {
        return Some("make([]byte, 512)".to_owned());
    }
    if ty != "interface{}" && ty != "any" {
        return decode_for_type(ty, last);
    }
    let name = func.name.to_ascii_lowercase();
    let param_name = param.name.to_ascii_lowercase();
    let parser_output =
        (name.contains("unmarshal") || name.contains("decode") || name.contains("deserialize"))
            && (index > 0
                || matches!(
                    param_name.as_str(),
                    "out" | "dst" | "result" | "value" | "v"
                ));
    Some(if parser_output {
        "new(interface{})".to_owned()
    } else {
        let data = if last { "c.rest()" } else { "c.bytesField()" };
        format!("append([]byte(nil), {data}...)")
    })
}

/// The platform half of the harness runtime, beside `bhf_harness.go`: mapping
/// the engine's shared coverage file and taking over stdout. Go picks the file
/// for the platform it builds on, so a harness (and the capsule that ships it)
/// builds on Linux and on Windows alike. Both files define
/// `bhfMapShared(path, size) []byte` (nil when the file cannot be mapped) and
/// `bhfControlPipe() *os.File` (the engine's control pipe, after stdout is
/// pointed at the null device).
const GO_OS_FILES: [(&str, &str); 4] = [
    ("bhf_os_unix.go", GO_OS_UNIX),
    ("bhf_dup_linux.go", GO_DUP_LINUX),
    ("bhf_dup_other.go", GO_DUP_OTHER),
    ("bhf_os_windows.go", GO_OS_WINDOWS),
];

/// The part of a harness that is the same for each, beside `bhf_harness.go`: the
/// loop that takes the engine's inputs, and what it reports of each. Of the two
/// files for the latter a build has one: `bhf_counters.go` with the tag
/// [`GO_COUNTERS_TAG`], for packages compiled with a fuzzer's counters
/// ([`go_build_harness`]), else `bhf_blocks.go`, for `go build -cover` and for a
/// build without coverage.
pub(crate) const GO_RUNTIME_FILES: [(&str, &str); 7] = [
    ("bhf_loop.go", include_str!("go_runtime/bhf_loop.go")),
    (
        "bhf_counters.go",
        include_str!("go_runtime/bhf_counters.go"),
    ),
    ("bhf_blocks.go", include_str!("go_runtime/bhf_blocks.go")),
    GO_OS_FILES[0],
    GO_OS_FILES[1],
    GO_OS_FILES[2],
    GO_OS_FILES[3],
];

const GO_OS_UNIX: &str = r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane): the harness runtime's POSIX half. Do not edit.

//go:build !windows

package main

import (
	"os"
	"syscall"
)

// bhfMapShared maps size bytes of the file at path, shared with the engine
// (open, ftruncate, mmap MAP_SHARED), or nil.
func bhfMapShared(path string, size int) []byte {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o600)
	if err != nil {
		return nil
	}
	_ = syscall.Ftruncate(fd, int64(size))
	m, err := syscall.Mmap(fd, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	_ = syscall.Close(fd)
	if err != nil {
		return nil
	}
	return m
}

// bhfControlPipe saves the control pipe (fd 1), then points fd 1 and os.Stdout
// at /dev/null.
func bhfControlPipe() *os.File {
	ctlFd, _ := syscall.Dup(1)
	control := os.NewFile(uintptr(ctlFd), "ctl")
	if dn, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		_ = bhfDupOnto(int(dn.Fd()), 1)
		os.Stdout = dn
	}
	return control
}
"#;

/// Linux has no `dup2` on its newer architectures, arm64 among them.
const GO_DUP_LINUX: &str = r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane). Do not edit.

package main

import "syscall"

// bhfDupOnto makes the descriptor onto another one of the file fd.
func bhfDupOnto(fd, onto int) error { return syscall.Dup3(fd, onto, 0) }
"#;

/// The other systems have `dup2` and most no `dup3`.
const GO_DUP_OTHER: &str = r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane). Do not edit.

//go:build !windows && !linux

package main

import "syscall"

// bhfDupOnto makes the descriptor onto another one of the file fd.
func bhfDupOnto(fd, onto int) error { return syscall.Dup2(fd, onto) }
"#;

const GO_OS_WINDOWS: &str = r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane): the harness runtime's Windows half. Do not edit.

//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// bhfMapShared maps size bytes of the file at path, shared with the engine
// (CreateFileMapping + MapViewOfFile, which write through to the file), or nil.
func bhfMapShared(path string, size int) []byte {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	file, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil
	}
	// The mapping keeps the file open; it and the view last as long as the process.
	mapping, err := syscall.CreateFileMapping(file, nil, syscall.PAGE_READWRITE, 0, uint32(size), nil)
	_ = syscall.CloseHandle(file)
	if err != nil {
		return nil
	}
	view, err := syscall.MapViewOfFile(mapping, syscall.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		return nil
	}
	return (*[1 << 30]byte)(unsafe.Pointer(view))[:size:size]
}

// bhfControlPipe keeps the control pipe (the stdout handle bhf gave the
// process), then points os.Stdout and the process's standard output handle
// at NUL.
func bhfControlPipe() *os.File {
	control := os.Stdout
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		os.Stdout = null
		stdout := syscall.STD_OUTPUT_HANDLE
		setStdHandle := syscall.NewLazyDLL("kernel32.dll").NewProc("SetStdHandle")
		_, _, _ = setStdHandle.Call(uintptr(stdout), null.Fd())
	}
	return control
}
"#;

/// The full harness `main.go`. All imports are referenced inside cursor methods so
/// none is "unused" regardless of which decode paths a given target uses.
/// `must_target`: the fuzz target is itself a `Must` function, so a panic a
/// `Must` function raises is its contract (`GO_CONTRACT_PANIC_RUNTIME`).
fn generate_main_go(import_path: &str, body: &str, must_target: bool) -> String {
    format!(
        r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane). Decodes fuzz bytes into typed args and
// calls the target; a recovered panic is a finding, unless a Must function
// raised it as its contract. Do not edit. BHF_FRAMED
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	tgt "{import_path}"
)

type cur struct {{
	d []byte
	p int
}}

func (c *cur) rest() []byte {{ r := c.d[c.p:]; c.p = len(c.d); return r }}
func (c *cur) u8() byte {{
	if c.p < len(c.d) {{
		v := c.d[c.p]
		c.p++
		return v
	}}
	return 0
}}
func (c *cur) i64() int64 {{
	var v uint64
	for i := 0; i < 8 && c.p < len(c.d); i++ {{
		v |= uint64(c.d[c.p]) << (8 * uint(i))
		c.p++
	}}
	return int64(v)
}}

// bytesField reads a length, one byte or, from 128 on, two, and then that many bytes
// (bounded by what remains): what a []byte or string parameter gets that is not the
// last one.
func (c *cur) bytesField() []byte {{
	n := int(c.u8())
	if n >= 0x80 {{
		n = (n&0x7f)<<8 | int(c.u8())
	}}
	if rem := len(c.d) - c.p; n > rem {{
		n = rem
	}}
	r := c.d[c.p : c.p+n]
	c.p += n
	return r
}}

// bhfArgs maps bytes to a command/state-machine argument vector. NUL is not
// accepted inside command-line arguments, so it is a lossless field boundary.
func bhfArgs(d []byte) []string {{ return strings.Split(string(d), "\x00") }}

// f64 decodes a float (and keeps the math import referenced even when no float
// param is decoded by a given target).
func (c *cur) f64() float64 {{ return math.Float64frombits(uint64(c.i64())) }}

// ctx supplies the canonical non-nil, non-cancelled context every real caller
// passes. A `context.Context` parameter carries no fuzz input — it is call
// context — and refusing it made the whole target undrivable. It must NOT be
// nil: a nil context panics the moment the callee touches Done()/Err(), and that
// panic would be bhf's fault, not a finding. This also keeps the context
// import referenced when no target decodes one.
func (c *cur) ctx() context.Context {{ return context.Background() }}

// reader keeps the io import referenced even when no io.Reader param is decoded.
var _ = io.EOF
var _ = bufio.NewReader
var _ = json.Unmarshal

// A target parameter's type may name syscall (it is among the imports a type
// can be qualified with); every platform has Getpid.
var _ = syscall.Getpid

{entry}{contract}// The fuzz target is itself a Must function (#399).
const bhfMustTarget = {must_target}

func runOne(data []byte) {{
	defer func() {{
		if r := recover(); r != nil {{
			if bhfContractPanic(r) {{
				return // the Must function rejected this input, as documented
			}}
			os.Stderr.WriteString("== bhf go finding: " + fmt.Sprint(r) + "\n")
			os.Stderr.Write(debug.Stack()) // stack frames so findings cluster by site
			_ = os.Stderr.Sync()
			bhfCovRecord() // this process answers no more
			os.Exit(86)
		}}
	}}()
	c := &cur{{d: data}}
	_ = c // JSON-only data arguments do not consume the byte cursor.
	_ = bytes.MinRead
{body}}}

func main() {{
	// The build's load gate: every package's init has run, stop before an input.
	if os.Getenv("{load_only}") != "" {{
		os.Stdout.WriteString("bhf edges: " + fmt.Sprint(bhfEdgeCount()) + "\n")
		return
	}}
	// Keep the control pipe (stdout) and point stdout at the null device, so
	// the target's prints can't corrupt the sync stream (#427).
	control := bhfControlPipe()
	if os.Getenv("BHF_FRAMED") != "" {{
		bhfServe(control, runOne)
		return
	}}
	// Per-spawn replay: argv[1] file else stdin.
	var data []byte
	if len(os.Args) > 1 {{
		if b, err := os.ReadFile(os.Args[1]); err == nil {{
			data = b
		}}
	}} else {{
		data, _ = io.ReadAll(os.Stdin)
	}}
	runOne(data)
}}
"#,
        import_path = import_path,
        body = body,
        entry = GO_TARGET_ENTRY_RUNTIME,
        contract = GO_CONTRACT_PANIC_RUNTIME,
        must_target = must_target,
        load_only = GO_LOAD_ONLY_ENV,
    )
}

/// The harness runtime's test for a `Must` function's documented panic
/// (#399). `MustX` panics on whatever `X` rejects, by contract. When the fuzz
/// target is itself a `Must` function (`bhfMustTarget`, set by
/// [`generate_main_go`]), a panic that a `Must` function raises rejects the
/// input rather than reporting a defect. A target that is no `Must` function
/// and passes its input to one (`regexp.MustCompile(filter)`) breaks that
/// contract, and the panic stays a finding. `template.Must` panics on a
/// template error, and the templates it checks are part of the program, so its
/// panic rejects the input under any target. A runtime fault (an index, nil,
/// conversion or divide error), even in a `Must` function's own body, is never
/// a contract, nor is a panic raised deeper, in code the `Must` function
/// calls. `log.Panic*` is seen through to its caller. The program defines
/// `bhfMustTarget`.
const GO_CONTRACT_PANIC_RUNTIME: &str = r#"// bhfContractPanic reports whether the panic being recovered (r) is a Must
// function's documented contract rather than a fault: one template.Must
// raised, or, when the fuzz target is a Must function, one a Must function
// raised. A runtime fault never is.
func bhfContractPanic(r interface{}) bool {
	if _, fault := r.(runtime.Error); fault {
		return false
	}
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	panicking := false
	for {
		frame, more := frames.Next()
		fn := frame.Function
		if panicking && !strings.HasPrefix(fn, "runtime.") && !bhfPanicHelper(fn) {
			return bhfTemplateMust(fn) || (bhfMustTarget && bhfMustName(fn))
		}
		if fn == "runtime.gopanic" {
			panicking = true
		}
		if !more {
			return false
		}
	}
}

// bhfTemplateMust: html/template.Must and text/template.Must.
func bhfTemplateMust(fn string) bool {
	return fn == "html/template.Must" || fn == "text/template.Must"
}

// bhfPanicHelper: log.Panic, log.Panicf, log.Panicln and the *log.Logger ones.
func bhfPanicHelper(fn string) bool {
	return strings.HasPrefix(fn, "log.Panic") || strings.HasPrefix(fn, "log.(*Logger).Panic")
}

// bhfMustName reports whether a frame's function (pkg/path.MustParse,
// pkg.(*T).MustDo, pkg.MustOf[...], or a closure in one) is named Must, or
// Must and then an upper-case letter.
func bhfMustName(fn string) bool {
	fn = strings.ReplaceAll(fn, "[...]", "")
	if i := strings.LastIndexByte(fn, '/'); i >= 0 {
		fn = fn[i+1:]
	}
	parts := strings.Split(fn, ".")
	for i := len(parts) - 1; i >= 1; i-- {
		if bhfGeneratedName(parts[i]) {
			continue // a closure or go/defer wrapper inside the function
		}
		rest, ok := strings.CutPrefix(parts[i], "Must")
		return ok && (rest == "" || (rest[0] >= 'A' && rest[0] <= 'Z'))
	}
	return false
}

func bhfGeneratedName(name string) bool {
	for _, prefix := range []string{"func", "gowrap", "deferwrap", ""} {
		digits, ok := strings.CutPrefix(name, prefix)
		if ok && digits != "" && strings.Trim(digits, "0123456789") == "" {
			return true
		}
	}
	return false
}

"#;

/// The harness runtime's target-entry proof: one byte in `BHF_TARGET_ENTRY_SHM`
/// once an input reached the target.
const GO_TARGET_ENTRY_RUNTIME: &str = r#"var bhfTargetEntered bool

func bhfMarkTargetEntry() {
	if bhfTargetEntered {
		return
	}
	path := os.Getenv("BHF_TARGET_ENTRY_SHM")
	if path == "" {
		return
	}
	if os.WriteFile(path, []byte{1}, 0o600) == nil {
		bhfTargetEntered = true
	}
}

"#;

/// Where in a fuzz test's harness dir the closure of the target module is
/// copied ([`stage_module_closure`]).
pub(crate) const FUZZ_MODULE_DIR: &str = "bhf_module";

/// The harness package the stand-in for `testing` is written to.
const FUZZ_SHIM_DIR: &str = "bhftesting";

/// The harness package an external (`package x_test`) fuzz test is copied to.
const FUZZ_EXTERNAL_PACKAGE: &str = "bhffuzz";

/// Most bytes, and files, one copy of a target module's closure may hold.
const MAX_MODULE_COPY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MODULE_COPY_FILES: usize = 50_000;

/// Most source-literal tokens a fuzz test's package adds to its dictionary.
const MAX_PACKAGE_TOKENS: usize = 256;

/// Build a Go native fuzz test (`func FuzzXxx(f *testing.F)` in a `_test.go`
/// file) as a harness the builtin engine drives.
///
/// `go test -fuzz` runs a fuzz test with its own engine, which bhf's cannot
/// drive, and a `_test.go` file is not part of any package `go build` builds.
/// So, as OSS-Fuzz builds native Go fuzzers: the test file is copied into its
/// package as an ordinary source file, with its `testing` import pointed at a
/// stand-in ([`GO_TESTING_SHIM`]) whose `F.Fuzz` hands bhf's inputs to the
/// fuzz target, and a generated `main` runs the fuzz test. The package and
/// what it imports from its module are COPIED into the harness dir
/// ([`stage_module_closure`]), each file with a `//line` directive naming the
/// original, because `go build -cover` reads the files it instruments from
/// disk and ignores a `-overlay`, and the scanned tree is never edited.
///
/// An input is decoded into the fuzz target's arguments in the layout bhf's
/// generated Go harnesses use; the fuzz test's `f.Add` seeds and its
/// `testdata/fuzz/<Name>` corpus are written in that layout to
/// [`crate::auto::provided::SEEDS_DIR`] by running the built harness once with
/// `BHF_GO_FUZZ_SEEDS` set. A recovered panic, or a failure the fuzz target
/// reports with `t.Error`/`t.Fatal`, is a finding, as it is to `go test`.
fn build_go_fuzz_test(
    go: &Path,
    candidate: &Candidate,
    work_dir: &Path,
    harness_id: &str,
) -> GoBuildResult {
    match build_go_fuzz_test_inner(go, candidate, work_dir, harness_id) {
        Ok(None) => GoBuildResult::Built { forced: None },
        Ok(Some(reason)) => GoBuildResult::NotEntered { reason },
        Err((reason, skip)) => GoBuildResult::Failed { reason, skip },
    }
}

/// A test file of the fuzz test's package, as read.
struct GoTestFile {
    path: PathBuf,
    text: String,
}

/// `Ok(Some(why))` when the fuzz test built but fails before it reads an
/// input ([`load_harness`]).
fn build_go_fuzz_test_inner(
    go: &Path,
    candidate: &Candidate,
    work_dir: &Path,
    harness_id: &str,
) -> Result<Option<String>, (String, bool)> {
    let source = crate::source_text::read_source_text(&candidate.source_path).map_err(|e| {
        (
            format!("read {}: {e}", candidate.source_path.display()),
            false,
        )
    })?;
    let tests = go_parser::parse_go_fuzz_tests(&source)
        .map_err(|_| ("failed to parse the Go fuzz test's file".to_owned(), true))?;
    let test = tests
        .iter()
        .find(|t| t.name == candidate.name && t.line == candidate.line)
        .or_else(|| tests.iter().find(|t| t.name == candidate.name))
        .cloned()
        .ok_or_else(|| {
            (
                format!("fuzz test `{}` no longer present in source", candidate.name),
                true,
            )
        })?;
    let target_abs = crate::workdir::plain_canonical(&candidate.source_path);
    let pkg_dir = target_abs
        .parent()
        .ok_or_else(|| ("Go fuzz test has no package directory".to_owned(), false))?
        .to_path_buf();
    let (internal_package, external) = match test.package.strip_suffix("_test") {
        Some(package) => (package.to_owned(), true),
        None => (test.package.clone(), false),
    };
    if external && internal_package == "main" {
        return Err((
            "an external test of a `main` package cannot import it".to_owned(),
            true,
        ));
    }

    let auto_dir = crate::auto::layout::harness_dir(work_dir, harness_id);
    std::fs::create_dir_all(&auto_dir)
        .map_err(|e| (format!("create {}: {e}", auto_dir.display()), false))?;
    crate::auto::provided::clear(&auto_dir)
        .map_err(|e| (format!("clear {}: {e}", auto_dir.display()), false))?;

    // The fuzz test's file, then the package's other test files, which a
    // second build adds when the first could not resolve a helper they
    // define. An external test's package also sees the package's internal
    // test files, which `go test` compiles into the package under test (an
    // `export_test.go` exporting what the external test calls): a third
    // build adds those to the package's copy.
    let fuzz_file = GoTestFile {
        path: target_abs.clone(),
        text: source,
    };
    let siblings = sibling_test_files(&pkg_dir, &target_abs, &test.package);
    let internal_tests = if external {
        sibling_test_files(&pkg_dir, &target_abs, &internal_package)
    } else {
        Vec::new()
    };
    let mut last = None;
    for (with_siblings, with_internal) in [(false, false), (true, false), (true, true)] {
        let adds = if with_internal {
            !internal_tests.is_empty()
        } else {
            !with_siblings || !siblings.is_empty()
        };
        if !adds {
            continue;
        }
        let mut files = vec![&fuzz_file];
        if with_siblings {
            files.extend(siblings.iter());
        }
        let internal: Vec<&GoTestFile> = if with_internal {
            internal_tests.iter().collect()
        } else {
            Vec::new()
        };
        match stage_and_build_fuzz_test(
            go,
            &test,
            &files,
            &internal,
            &pkg_dir,
            &internal_package,
            external,
            &auto_dir,
            work_dir,
        ) {
            Ok(()) => {
                last = None;
                break;
            }
            Err(error) => {
                let retry = error.0.contains("undefined:");
                last = Some(error);
                if !retry {
                    break;
                }
            }
        }
    }
    if let Some(error) = last {
        return Err(error);
    }
    let bin = auto_dir.join(crate::auto::layout::harness_exe_name("main"));
    if let Err(reason) = load_harness(&bin, &auto_dir) {
        return Ok(Some(reason));
    }
    probe_fuzz_test(&auto_dir, candidate, &test, &pkg_dir).map(|()| None)
}

/// The other `_test.go` files of `pkg_dir` in `package`.
fn sibling_test_files(pkg_dir: &Path, fuzz_file: &Path, package: &str) -> Vec<GoTestFile> {
    let Ok(entries) = std::fs::read_dir(pkg_dir) else {
        return Vec::new();
    };
    let mut files: Vec<GoTestFile> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path != fuzz_file
                && path.is_file()
                && path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().ends_with("_test.go"))
        })
        .filter_map(|path| {
            let text = crate::source_text::read_source_text(&path).ok()?;
            (parse_go_package(&text).ok()? == package).then_some(GoTestFile { path, text })
        })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files
}

/// The harness file name a test file is copied to: `parse_test.go` becomes
/// `bhf_fuzztest_parse.go`, an ordinary source file.
fn fuzz_test_copy_name(path: &Path) -> String {
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix("_test.go"))
        .unwrap_or("fuzz");
    format!("bhf_fuzztest_{stem}.go")
}

/// Stage the fuzz test's `files` (the fuzz test's first) and, for an
/// external test, the package's `internal` test files, and build them.
#[allow(clippy::too_many_arguments)]
fn stage_and_build_fuzz_test(
    go: &Path,
    test: &go_parser::GoFuzzTest,
    files: &[&GoTestFile],
    internal: &[&GoTestFile],
    pkg_dir: &Path,
    internal_package: &str,
    external: bool,
    auto_dir: &Path,
    work_dir: &Path,
) -> Result<(), (String, bool)> {
    let io = |what: &str, error: std::io::Error| (format!("{what}: {error}"), false);
    for stale in [
        FUZZ_MODULE_DIR,
        FUZZ_SHIM_DIR,
        FUZZ_EXTERNAL_PACKAGE,
        LOOSE_PACKAGE_DIR,
    ] {
        let _ = std::fs::remove_dir_all(auto_dir.join(stale));
    }
    let rename_main = internal_package == "main";
    // The copy of the target's module, its module path, the target package's
    // import path and its directory in the copy.
    let (copy_root, module_path, import_path, copy_pkg_dir, gated_go_mod) =
        match find_go_module(&files[0].path) {
            Some((mod_root, module_path)) => {
                let copy_root = auto_dir.join(FUZZ_MODULE_DIR);
                let harness = harness_module_path(&module_path);
                let shim = format!("{harness}/{FUZZ_SHIM_DIR}");
                let imports: Vec<String> = files
                    .iter()
                    .chain(internal)
                    .flat_map(|file| go_parser::parse_go_imports(&file.text).unwrap_or_default())
                    .filter(|path| path != "testing" && *path != shim)
                    .collect();
                stage_module_closure(
                    &mod_root,
                    &module_path,
                    pkg_dir,
                    &imports,
                    rename_main,
                    &copy_root,
                    work_dir,
                )
                .map_err(|reason| (reason, true))?;
                let import_path = compute_import_path(&module_path, &mod_root, &files[0].path);
                let relative = pkg_dir.strip_prefix(&mod_root).unwrap_or(Path::new(""));
                let copy_pkg_dir = copy_root.join(relative);
                let gated = copy_root.join("go.mod");
                (
                    copy_root,
                    module_path,
                    import_path,
                    copy_pkg_dir,
                    Some(gated),
                )
            }
            None => {
                let (copy_root, module_path) =
                    loose_package_module(&files[0].path, auto_dir, internal_package)
                        .map_err(|reason| (reason, false))?;
                (
                    copy_root.clone(),
                    module_path.clone(),
                    module_path,
                    copy_root,
                    None,
                )
            }
        };
    let harness = harness_module_path(&module_path);
    let shim = format!("{harness}/{FUZZ_SHIM_DIR}");

    // The test files, as ordinary sources: an internal test's in its package
    // (in the copy), an external test's in a harness package of its own.
    let external_dir = auto_dir.join(FUZZ_EXTERNAL_PACKAGE);
    for file in files {
        let text = go_parser::rewrite_testing_import(&file.text, &shim)
            .unwrap_or_else(|| file.text.clone());
        let name = fuzz_test_copy_name(&file.path);
        if external {
            std::fs::create_dir_all(&external_dir)
                .map_err(|e| io("create the external test's package", e))?;
            let copied = external_test_source(&file.path, &text, &test.package);
            std::fs::write(external_dir.join(&name), copied)
                .map_err(|e| io("write the fuzz test", e))?;
        } else {
            std::fs::create_dir_all(&copy_pkg_dir)
                .map_err(|e| io("create the fuzz test's package", e))?;
            std::fs::write(
                copy_pkg_dir.join(&name),
                loose_go_source(&file.path, &text, rename_main),
            )
            .map_err(|e| io("write the fuzz test", e))?;
        }
    }
    for file in internal {
        let text = go_parser::rewrite_testing_import(&file.text, &shim)
            .unwrap_or_else(|| file.text.clone());
        std::fs::create_dir_all(&copy_pkg_dir)
            .map_err(|e| io("create the fuzz test's package", e))?;
        std::fs::write(
            copy_pkg_dir.join(fuzz_test_copy_name(&file.path)),
            loose_go_source(&file.path, &text, false),
        )
        .map_err(|e| io("write the package's test file", e))?;
    }
    let shim_dir = auto_dir.join(FUZZ_SHIM_DIR);
    std::fs::create_dir_all(&shim_dir).map_err(|e| io("create the testing stand-in", e))?;
    std::fs::write(shim_dir.join("testing.go"), GO_TESTING_SHIM)
        .map_err(|e| io("write the testing stand-in", e))?;

    let entry_import = if external {
        format!("{harness}/{FUZZ_EXTERNAL_PACKAGE}")
    } else {
        import_path.clone()
    };
    let corpus = pkg_dir.join("testdata").join("fuzz").join(&test.name);
    let main_go = generate_fuzz_test_main_go(&entry_import, &shim, &test.name, pkg_dir, &corpus);
    for (name, text) in
        std::iter::once(("bhf_harness.go", main_go.as_str())).chain(GO_RUNTIME_FILES)
    {
        std::fs::write(auto_dir.join(name), text).map_err(|e| io("write the harness", e))?;
    }
    let tokens: Vec<String> = package_dictionary_tokens(&pkg_dir.join("any.go"))
        .into_iter()
        .flat_map(|(_, tokens)| tokens)
        .map(|(token, _)| token)
        .collect();
    append_json_seed_dictionary(auto_dir, &tokens)
        .map_err(|e| io("write the fuzz test's dictionary", e))?;
    let relative_copy = format!(
        "./{}",
        copy_root
            .strip_prefix(auto_dir)
            .unwrap_or(&copy_root)
            .to_string_lossy()
            .replace('\\', "/")
    );
    let go_mod = format!(
        "module {harness}\n\ngo 1.21\n\nrequire {module_path} {version}\n\nreplace {module_path} => {root}\n{others}",
        version = placeholder_module_version(&module_path),
        root = serde_json::to_string(&relative_copy).expect("serializing a path string cannot fail"),
        others = find_go_module(&files[0].path)
            .map(|(mod_root, module_path)| other_modules(&mod_root, &module_path))
            .unwrap_or_default(),
    );
    copy_go_sum(&copy_root, auto_dir);
    std::fs::write(auto_dir.join("go.mod"), go_mod).map_err(|e| io("write go.mod", e))?;

    let bin = auto_dir.join(crate::auto::layout::harness_exe_name("main"));
    let _ = std::fs::remove_file(&bin);
    let place = GoPlace::of_its_own(auto_dir);
    let mut tidy = place.go(go);
    tidy.args(["mod", "tidy"]);
    let _ =
        crate::command_output::output_with_timeout(&mut tidy, std::time::Duration::from_secs(300));
    let scope = GoCoverageScope {
        module_path: &module_path,
        import_path: &import_path,
    };
    let mut build = go_build_harness(go, auto_dir, &bin, &scope, &place);
    let version_gated = build.as_ref().is_ok_and(is_version_gated);
    if let (true, Some(go_mod), Some(local)) = (version_gated, gated_go_mod, local_go_minor(go)) {
        // The copy is bhf's own, so its `go` directive is lowered in place.
        if let Ok(text) = std::fs::read_to_string(&go_mod) {
            if std::fs::write(&go_mod, lower_go_mod_directive(&text, &local)).is_ok() {
                build = go_build_harness(go, auto_dir, &bin, &scope, &place);
            }
        }
    }
    match build {
        Ok(out) if out.status.success() && bin.is_file() => {
            drop_unneeded_directories(auto_dir);
            Ok(())
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let skip = is_unresolved(&out)
                || stderr.contains("toolchain not available")
                || stderr.contains("requires go >=");
            let first = stderr
                .lines()
                .find(|line| line.contains(".go:") || line.contains("undefined"))
                .or_else(|| stderr.lines().last())
                .unwrap_or("");
            Err((format!("go build of fuzz test failed: {first}"), skip))
        }
        Err(e) => Err((format!("could not run go build: {e}"), false)),
    }
}

/// The module under test and the target's package in it: what a harness measures
/// the coverage of.
struct GoCoverageScope<'a> {
    module_path: &'a str,
    import_path: &'a str,
}

impl GoCoverageScope<'_> {
    /// The builds to try, in this order: the first that builds, and has something to
    /// report, is the harness.
    ///
    /// - With the counters and the calls that the compiler adds for a fuzzer, as
    ///   `go test -fuzz` builds (`-d=libfuzzer`): the harness reads each edge's count
    ///   from memory, and learns what the target compares
    ///   (`go_runtime/bhf_counters.go`). The two names of the counters are the
    ///   linker's, and from Go 1.23 on it lets only the standard library say them,
    ///   unless it is told not to look. First in the target's module, the modules it
    ///   uses and the parsers of the standard library ([`GO_STD_PARSERS`]), then, if
    ///   these are too many, in the target's module only.
    /// - With `go build -cover`, `atomic` as `WriteCounters` needs it, whose counters
    ///   are written out and parsed after every input, and say nothing of
    ///   comparisons (`go_runtime/bhf_blocks.go`).
    /// - Without coverage.
    fn builds(&self, go_minor: Option<u32>) -> Vec<GoBuild> {
        let harness = harness_module_path(self.module_path);
        let counted = |packages: &str| format!("-gcflags={packages}=-d=libfuzzer");
        let with_counters = |packages: Vec<String>, most_edges| {
            let mut args = vec![format!("-tags={GO_COUNTERS_TAG}")];
            // Of the patterns that a package matches the last one counts.
            args.extend(packages);
            // The harness would count itself. No calls inlined into it: a target that
            // is short enough would be there without its counters.
            args.push(format!("-gcflags={harness}=-l"));
            args.push(format!("-gcflags={harness}/{FUZZ_SHIM_DIR}="));
            GoBuild { args, most_edges }
        };
        let everywhere = [counted("all"), "-gcflags=std=".to_owned()]
            .into_iter()
            .chain(GO_STD_PARSERS.iter().map(|packages| counted(packages)))
            .collect();
        let module = vec![counted(&format!("{}/...", self.module_path))];
        let blocks = coverage_package_patterns(self.module_path, self.import_path)
            .into_iter()
            .map(|pattern| {
                vec![
                    format!("-tags={GO_BLOCKS_TAG}"),
                    "-cover".to_owned(),
                    "-covermode=atomic".to_owned(),
                    // `-cover` alone instruments only the packages being BUILT, which
                    // here is just the generated harness `main` — the target library
                    // arrives as a dependency through the module `replace` and would be
                    // left uninstrumented, so the lane's coverage would measure the
                    // harness fuzzing itself. `-coverpkg` includes both the target scope
                    // and generated main package; Go's coverage API needs the latter to
                    // initialize its counter mode.
                    format!("-coverpkg={pattern}"),
                ]
            });
        [
            with_counters(everywhere, MOST_EDGES_EVERYWHERE),
            with_counters(module, usize::MAX),
        ]
        .into_iter()
        .chain(blocks.chain([Vec::new()]).map(|args| GoBuild {
            args,
            most_edges: usize::MAX,
        }))
        .map(|mut build| {
            // The target can say such names as well.
            if go_minor.is_none_or(|minor| minor >= FIRST_TO_CHECK_LINKNAMES) {
                build.args.push("-ldflags=-checklinkname=0".to_owned());
            }
            build
        })
        .collect()
    }
}

/// The first Go 1 release whose linker refuses the names of the standard library in
/// other packages, and has a flag for not looking.
const FIRST_TO_CHECK_LINKNAMES: u32 = 23;

/// A `go build` of a harness.
struct GoBuild {
    args: Vec<String>,
    /// With more edges than these, the next build is the better one.
    most_edges: usize,
}

/// What a harness with counters outside the target's module may have: it looks at
/// all of them after every input.
const MOST_EDGES_EVERYWHERE: usize = 1 << 18;

/// The packages of the standard library that take a document apart. A target that
/// leaves that to them (`json.Unmarshal`) is a few edges behind it, and a fuzzer that
/// sees nothing of them does not find a document they take. The rest of the library
/// has no counters: what is under every program costs more than it says, and some of
/// it runs beside the target.
const GO_STD_PARSERS: [&str; 16] = [
    "archive/...",
    "compress/...",
    "crypto/x509/...",
    "debug/...",
    "encoding/...",
    "go/...",
    "html/...",
    "image/...",
    "mime/...",
    "net/http/...",
    "net/mail",
    "net/netip",
    "net/textproto",
    "net/url",
    "regexp/...",
    "text/...",
];

/// Whether `go build` refused the module for its `go` directive: it will however it is
/// asked.
fn is_version_gated(build: &std::process::Output) -> bool {
    !build.status.success() && String::from_utf8_lossy(&build.stderr).contains("requires go >=")
}

/// Whether `go build` did not find a module that the harness needs, or could not
/// download it.
fn is_unresolved(build: &std::process::Output) -> bool {
    const SAID: [&str; 12] = [
        "cannot find module",
        "missing go.sum",
        "no required module",
        "dial tcp",
        "i/o timeout",
        "module lookup disabled",
        "unrecognized import path",
        "unknown revision",
        "404 Not Found",
        "410 Gone",
        "could not read Username",
        "invalid version",
    ];
    let stderr = String::from_utf8_lossy(&build.stderr);
    !build.status.success() && SAID.iter().any(|said| stderr.contains(said))
}

/// Where a harness is built, and as which package.
#[derive(Clone, Copy)]
struct GoPlace<'a> {
    dir: &'a Path,
    package: &'a str,
    /// A file for `-overlay`.
    overlay: Option<&'a Path>,
    /// `dir` is a module that bhf wrote, and not the target's. A workspace (`go.work`)
    /// that the work directory is in does not have it.
    own_module: bool,
}

impl<'a> GoPlace<'a> {
    fn of_its_own(dir: &'a Path) -> Self {
        Self {
            dir,
            package: ".",
            overlay: None,
            own_module: true,
        }
    }

    /// The command `go`, in this place.
    fn go(&self, go: &Path) -> Command {
        let mut command = Command::new(go);
        // GOTOOLCHAIN=local: use the INSTALLED Go, never auto-download a newer
        // toolchain a target's `go 1.x` directive asks for (that needs network + is
        // an env limit, not a bhf failure). The version-compatible majority then
        // still builds.
        command
            .current_dir(self.dir)
            .env("GOTOOLCHAIN", "local")
            .env("GOWORK", "off");
        if self.own_module {
            command.env("GOFLAGS", "-mod=mod");
        } else {
            command.env("GOFLAGS", "-mod=vendor");
        }
        command
    }
}

/// `go build` the harness in `auto_dir` as a package of the target's own module at
/// `mod_root`, where `-overlay` has its files without writing any. Go then finds the
/// modules that the target needs as for the target's own build, in its `vendor`
/// directory. `lowered` is the overlay of [`write_lowered_go_overlay`]. `None` when
/// the module has no such directory, or this could not be asked for.
fn go_build_inside(
    go: &Path,
    auto_dir: &Path,
    mod_root: &Path,
    bin: &Path,
    scope: &GoCoverageScope,
    lowered: Option<&Path>,
) -> Option<std::process::Output> {
    if !mod_root.join("vendor").join("modules.txt").is_file() {
        return None;
    }
    let here = std::path::absolute(auto_dir).ok()?;
    let there = std::path::absolute(mod_root).ok()?.join(GO_HARNESS_DIR);
    if there.exists() || here.starts_with(&there) {
        return None;
    }
    let mut overlay: serde_json::Value = match lowered {
        Some(lowered) => serde_json::from_slice(&std::fs::read(lowered).ok()?).ok()?,
        None => serde_json::json!({ "Replace": {} }),
    };
    let runtime = GO_RUNTIME_FILES.iter().map(|(name, _)| *name);
    for name in std::iter::once("bhf_harness.go").chain(runtime) {
        overlay["Replace"][there.join(name).to_str()?] = here.join(name).to_str()?.into();
    }
    let file = here.join("bhf_inside_overlay.json");
    std::fs::write(&file, overlay.to_string()).ok()?;
    let place = GoPlace {
        dir: mod_root,
        package: &format!("./{GO_HARNESS_DIR}"),
        overlay: Some(&file),
        own_module: false,
    };
    let bin = std::path::absolute(bin).ok()?;
    go_build_harness(go, auto_dir, &bin, scope, &place).ok()
}

/// The directory of the harness's package in [`go_build_inside`], and the last element
/// of its path wherever it is ([`harness_module_path`]).
const GO_HARNESS_DIR: &str = "bhfharness";

/// `go build` the harness whose files are in `auto_dir`, in `place`, with the best
/// coverage of [`GoCoverageScope::builds`] that it can have.
fn go_build_harness(
    go: &Path,
    auto_dir: &Path,
    bin: &Path,
    scope: &GoCoverageScope,
    place: &GoPlace,
) -> std::io::Result<std::process::Output> {
    let go_minor =
        local_go_minor(go).and_then(|version| version.split_once('.')?.1.parse::<u32>().ok());
    let mut last = Err(std::io::Error::other("no build was tried"));
    for build in scope.builds(go_minor) {
        let mut cmd = place.go(go);
        // Flags MUST precede the `.` package argument — `go build` stops parsing
        // flags at the first non-flag, so an `-overlay` placed after `.` is
        // silently treated as a package pattern and ignored.
        cmd.args(["build", "-o"]).arg(bin).args(&build.args);
        if let Some(overlay) = place.overlay {
            cmd.arg(format!("-overlay={}", overlay.display()));
        }
        cmd.arg(place.package);
        last = crate::command_output::output_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(30 * 60),
        );
        let Ok(out) = &last else { continue };
        // The flags make no difference to either, but that `-coverpkg` names packages
        // which the harness does not need.
        let names_more = build.args.iter().any(|arg| arg.starts_with("-coverpkg"));
        if is_version_gated(out) || (is_unresolved(out) && !names_more) {
            break;
        }
        let built = out.status.success() && bin.is_file();
        let better_next = |edges| edges == 0 || edges > build.most_edges;
        if built && !matches!(load_harness(bin, auto_dir), Ok(Some(edges)) if better_next(edges)) {
            break;
        }
    }
    last
}

/// Copy the package at `pkg_dir` of the module at `mod_root`, and every package
/// of the module it imports (directly, through `imports`, or through another
/// copied package), into `dest`, with the module's `go.mod` and `go.sum`.
///
/// Each `.go` file (but a test file) is copied with a `//line` directive naming
/// the original, so panics and coverage name the project's files; every other
/// regular file of a copied package (assembly, cgo sources, embedded files) is
/// copied as it is, and so is each subdirectory a `//go:embed` names. Hidden
/// and `testdata` directories, nested modules, the work dir and symlinks are
/// not copied. The copy is refused past [`MAX_MODULE_COPY_BYTES`] or
/// [`MAX_MODULE_COPY_FILES`].
fn stage_module_closure(
    mod_root: &Path,
    module_path: &str,
    pkg_dir: &Path,
    imports: &[String],
    rename_main: bool,
    dest: &Path,
    work_dir: &Path,
) -> Result<(), String> {
    let mut budget = CopyBudget::default();
    std::fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    for name in ["go.mod", "go.sum"] {
        let from = mod_root.join(name);
        if from.is_file() {
            budget.copy(&from, &dest.join(name))?;
        }
    }
    let package_dir = |import: &str| -> Option<PathBuf> {
        let rest = if import == module_path {
            ""
        } else {
            import.strip_prefix(module_path)?.strip_prefix('/')?
        };
        let dir = mod_root.join(rest);
        dir.is_dir().then_some(dir)
    };
    let work_dir = crate::workdir::plain_canonical(work_dir);
    let mut queue: std::collections::VecDeque<PathBuf> =
        std::iter::once(pkg_dir.to_path_buf()).collect();
    queue.extend(imports.iter().filter_map(|import| package_dir(import)));
    let mut seen = std::collections::BTreeSet::new();
    while let Some(dir) = queue.pop_front() {
        if !seen.insert(dir.clone()) || crate::workdir::plain_canonical(&dir).starts_with(&work_dir)
        {
            continue;
        }
        let relative = dir.strip_prefix(mod_root).unwrap_or(Path::new(""));
        let copy = dest.join(relative);
        std::fs::create_dir_all(&copy).map_err(|e| format!("create {}: {e}", copy.display()))?;
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut embedded = std::collections::BTreeSet::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with("_test.go") {
                continue;
            }
            if !name.ends_with(".go") {
                budget.copy(&path, &copy.join(&name))?;
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                budget.copy(&path, &copy.join(&name))?;
                continue;
            };
            for import in go_parser::parse_go_imports(&text).unwrap_or_default() {
                if let Some(imported) = package_dir(&import) {
                    queue.push_back(imported);
                }
            }
            embedded.extend(embed_dirs(&text));
            let renamed = rename_main && dir == pkg_dir;
            budget.charge(text.len() as u64)?;
            std::fs::write(copy.join(&name), loose_go_source(&path, &text, renamed))
                .map_err(|e| format!("copy {}: {e}", path.display()))?;
        }
        for sub in embedded {
            let from = dir.join(&sub);
            if from.is_dir() {
                budget.copy_tree(&from, &copy.join(&sub))?;
            }
        }
    }
    Ok(())
}

/// The first path element of each pattern a `//go:embed` line names: a
/// directory to copy with the package.
fn embed_dirs(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("//go:embed "))
        .flat_map(|patterns| patterns.split_whitespace())
        .map(|pattern| {
            pattern
                .trim_matches(['"', '`'])
                .trim_start_matches("all:")
                .split('/')
                .next()
                .unwrap_or("")
                .to_owned()
        })
        .filter(|first| {
            !first.is_empty()
                && !first.starts_with('.')
                && *first != "testdata"
                && !first.contains(['*', '?', '['])
        })
        .collect()
}

/// What a module copy has taken so far.
#[derive(Default)]
struct CopyBudget {
    bytes: u64,
    files: usize,
}

impl CopyBudget {
    fn charge(&mut self, bytes: u64) -> Result<(), String> {
        self.bytes += bytes;
        self.files += 1;
        if self.bytes > MAX_MODULE_COPY_BYTES || self.files > MAX_MODULE_COPY_FILES {
            return Err(format!(
                "the fuzz test's packages hold more than {} MiB or {MAX_MODULE_COPY_FILES} \
                 files; too many to stage a copy of",
                MAX_MODULE_COPY_BYTES / (1024 * 1024)
            ));
        }
        Ok(())
    }

    fn copy(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        let len = std::fs::symlink_metadata(from)
            .map_err(|e| format!("read {}: {e}", from.display()))?
            .len();
        self.charge(len)?;
        std::fs::copy(from, to)
            .map(|_| ())
            .map_err(|e| format!("copy {}: {e}", from.display()))
    }

    /// Copy the regular files under `from`, but hidden directories, nested
    /// modules and symlinks.
    fn copy_tree(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        if from.join("go.mod").exists() {
            return Ok(());
        }
        std::fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
        let entries =
            std::fs::read_dir(from).map_err(|e| format!("read {}: {e}", from.display()))?;
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') {
                continue;
            }
            if kind.is_dir() {
                self.copy_tree(&entry.path(), &to.join(&name))?;
            } else if kind.is_file() {
                self.copy(&entry.path(), &to.join(&name))?;
            }
        }
        Ok(())
    }
}

/// A copied external test file (`package x_test`): a `//line` directive
/// naming `original`, then the source, its package clause renamed to
/// [`FUZZ_EXTERNAL_PACKAGE`]. Every line keeps its number.
fn external_test_source(original: &Path, text: &str, package: &str) -> String {
    let mut out = format!("//line {}:1\n", original.display());
    let mut renamed = false;
    let mut in_block_comment = false;
    for line in text.split_inclusive('\n') {
        if !renamed && !in_block_comment {
            let clause = line
                .strip_prefix("package")
                .map(|rest| rest.trim_start_matches([' ', '\t']))
                .and_then(|name| name.strip_prefix(package))
                .filter(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'));
            if let Some(after) = clause {
                out.push_str(&format!("package {FUZZ_EXTERNAL_PACKAGE}{after}"));
                renamed = true;
                continue;
            }
        }
        if let Some((_, after)) = line.rsplit_once("/*") {
            in_block_comment = !after.contains("*/");
        } else if in_block_comment && line.contains("*/") {
            in_block_comment = false;
        }
        out.push_str(line);
    }
    out
}

/// The files of the Go package in `pkg_dir` that are no tests, those of `first`
/// before the others.
fn package_sources(pkg_dir: &Path, first: Option<&Path>) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(pkg_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "go")
                && !path.to_string_lossy().ends_with("_test.go")
        })
        .collect();
    let first = first.and_then(Path::file_name);
    files.sort_by_key(|path| (path.file_name() != first, path.clone()));
    files
}

/// The functions of the Go package of the file at `source` that make a value of the
/// data they are given, for the rank of the methods of this file that read it.
///
/// Discovery asks once for each file, so those of the last packages are kept for as
/// long as their files are the same.
pub(crate) fn package_constructors(source: &Path) -> Arc<Vec<GoFunc>> {
    type Stamp = Vec<(PathBuf, Option<(u64, std::time::SystemTime)>)>;
    static LAST: Mutex<Vec<(Stamp, Arc<Vec<GoFunc>>)>> = Mutex::new(Vec::new());
    const PACKAGES: usize = 16;
    // More are generated, by the hundred, and looking at each for each takes long.
    const MOST_FILES: usize = 256;

    let files = package_sources(source.parent().unwrap_or(Path::new(".")), None);
    if files.len() > MOST_FILES {
        return Arc::default();
    }
    let state = |file: &PathBuf| {
        let metadata = file.metadata().ok()?;
        Some((metadata.len(), metadata.modified().ok()?))
    };
    let stamp: Stamp = files.iter().map(|f| (f.clone(), state(f))).collect();
    let last = || LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, known)) = last().iter().find(|(of, _)| *of == stamp) {
        return known.clone();
    }
    let mut found = Vec::new();
    for file in &files {
        let text = crate::source_text::read_source_text(file).unwrap_or_default();
        if text.contains("func New") {
            let functions = go_parser::parse_go_functions(&text).unwrap_or_default();
            let given_data = target_rank::go_rank::is_data_constructor;
            found.extend(functions.into_iter().filter(given_data));
        }
    }
    let found = Arc::new(found);
    let mut last = last();
    if last.len() == PACKAGES {
        last.remove(0);
    }
    last.push((stamp, found.clone()));
    found
}

/// Dictionary tokens, each with the lines it is on.
type LocatedTokens = Vec<(String, Vec<u32>)>;

/// What the package of the file at `source` compares its input with and calls the
/// fields of a document, by file, for a target's dictionary: all of its own file, and
/// then of the others, where its types often are, until there are
/// [`MAX_PACKAGE_TOKENS`].
pub(crate) fn package_dictionary_tokens(source: &Path) -> Vec<(PathBuf, LocatedTokens)> {
    let mut known = std::collections::HashSet::new();
    let mut found = Vec::new();
    for file in package_sources(source.parent().unwrap_or(Path::new(".")), Some(source)) {
        let own = file.file_name() == source.file_name();
        let Ok(text) = crate::source_text::read_source_text(&file) else {
            continue;
        };
        let mut tokens = go_parser::extract_go_dictionary_tokens_located(&text).unwrap_or_default();
        tokens.retain(|(token, _)| {
            (own || known.len() < MAX_PACKAGE_TOKENS) && known.insert(token.clone())
        });
        if !tokens.is_empty() {
            found.push((file, tokens));
        }
        if known.len() >= MAX_PACKAGE_TOKENS {
            break;
        }
    }
    found
}

/// Run the built fuzz test once with `BHF_GO_FUZZ_SEEDS`: it sets the test up
/// (which must reach `f.Fuzz`) and writes its starting inputs, then record it
/// as a provided harness.
fn probe_fuzz_test(
    auto_dir: &Path,
    candidate: &Candidate,
    test: &go_parser::GoFuzzTest,
    pkg_dir: &Path,
) -> Result<(), (String, bool)> {
    let bin = auto_dir.join(crate::auto::layout::harness_exe_name("main"));
    let seeds = auto_dir.join(crate::auto::provided::SEEDS_DIR);
    let summary = auto_dir.join(format!("{}.txt", crate::auto::provided::SEEDS_DIR));
    let _ = std::fs::remove_file(&summary);
    let mut probe = Command::new(&bin);
    probe
        .env("BHF_GO_FUZZ_SEEDS", &seeds)
        .env_remove("BHF_FRAMED")
        .current_dir(auto_dir)
        .stdin(std::process::Stdio::null());
    let out =
        crate::command_output::output_with_timeout(&mut probe, std::time::Duration::from_secs(60))
            .map_err(|e| (format!("could not run the fuzz test harness: {e}"), false))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        if let Some(why) = stderr
            .lines()
            .find_map(|line| line.strip_prefix("== bhf go fuzz test setup: "))
        {
            return Err((format!("fuzz test could not be set up: {why}"), true));
        }
        return Err((
            format!(
                "the fuzz test harness failed to start ({}): {}",
                out.status,
                stderr.lines().last().unwrap_or("")
            ),
            false,
        ));
    }
    let counts = std::fs::read_to_string(&summary).unwrap_or_default();
    let _ = std::fs::remove_file(&summary);
    let mut numbers = counts
        .split_whitespace()
        .map(|n| n.parse::<usize>().unwrap_or(0));
    let written = numbers.next().unwrap_or(0);
    let skipped = numbers.next().unwrap_or(0);
    let corpus = pkg_dir.join("testdata").join("fuzz").join(&test.name);
    let mut notes = Vec::new();
    if skipped > 0 {
        notes.push(format!(
            "{skipped} seed(s) could not be used: not in the `go test fuzz v1` encoding, or not \
             of the fuzz target's argument types"
        ));
    }
    let record = crate::auto::provided::ProvidedRecord {
        seeds: written,
        seed_sources: corpus.is_dir().then_some(corpus).into_iter().collect(),
        notes,
        ..crate::auto::provided::ProvidedRecord::new(
            crate::auto::provided::Origin::GoFuzzTest,
            &test.name,
            &candidate.source_path,
        )
    };
    crate::auto::provided::write_record(auto_dir, &record)
        .map_err(|e| (format!("record the provided harness: {e}"), false))
}

/// The harness `main` of a native fuzz test: it runs the fuzz test `name`
/// (from `entry_import`) through the stand-in `testing` package at
/// `shim_import`, whose `f.Fuzz` hands it the framed input loop.
fn generate_fuzz_test_main_go(
    entry_import: &str,
    shim_import: &str,
    name: &str,
    package_dir: &Path,
    corpus: &Path,
) -> String {
    let quote = |path: &Path| {
        serde_json::to_string(&path.to_string_lossy()).expect("serializing a string cannot fail")
    };
    format!(
        r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane): runs the project's native fuzz test {name}
// on bhf's engine. A recovered panic, or a failure the fuzz target reports
// through its *testing.T, is a finding. Do not edit. BHF_FRAMED
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"

	testing "{shim_import}"
	tgt "{entry_import}"
)

{entry}func runOne(run func([]byte), data []byte) {{
	defer func() {{
		if r := recover(); r != nil {{
			os.Stderr.WriteString("== bhf go finding: " + fmt.Sprint(r) + "\n")
			os.Stderr.Write(debug.Stack()) // stack frames so findings cluster by site
			_ = os.Stderr.Sync()
			bhfCovRecord() // this process answers no more
			os.Exit(86)
		}}
	}}()
	bhfMarkTargetEntry()
	run(data)
}}

func main() {{
	// The build's load gate: every package's init has run, stop before an input.
	if os.Getenv("{load_only}") != "" {{
		os.Stdout.WriteString("bhf edges: " + fmt.Sprint(bhfEdgeCount()) + "\n")
		return
	}}
	// The fuzz test runs in its package's directory, as under go test, so a
	// replayed input named relative to where bhf started the harness is
	// resolved first.
	if len(os.Args) > 1 {{
		if abs, err := filepath.Abs(os.Args[1]); err == nil {{
			os.Args[1] = abs
		}}
	}}
	// Keep the control pipe (stdout) and point stdout at the null device, so
	// the fuzz test's prints can't corrupt the sync stream.
	control := bhfControlPipe()
	// An input that fails the test leaves its coverage too.
	testing.OnExit = bhfCovRecord
	loop := func(run func([]byte)) {{
		if os.Getenv("BHF_FRAMED") != "" {{
			bhfServe(control, func(data []byte) {{ runOne(run, data) }})
			return
		}}
		// Per-spawn replay: argv[1] file else stdin.
		var data []byte
		if len(os.Args) > 1 {{
			if b, err := os.ReadFile(os.Args[1]); err == nil {{
				data = b
			}}
		}} else {{
			data, _ = io.ReadAll(os.Stdin)
		}}
		runOne(run, data)
	}}
	testing.BhfMain("{name}", tgt.{name}, {dir}, {corpus}, os.Getenv("BHF_GO_FUZZ_SEEDS"), loop)
}}
"#,
        entry = GO_TARGET_ENTRY_RUNTIME,
        load_only = GO_LOAD_ONLY_ENV,
        dir = quote(package_dir),
        corpus = quote(corpus),
    )
}

/// The stand-in for the standard `testing` package a native fuzz test is
/// built against (package `testing` at `<harness>/bhftesting`). Its `F`
/// collects the `f.Add` seeds and runs bhf's inputs through the `f.Fuzz`
/// target; `T`, `B`, `M` and the package functions are there so the rest of a
/// test file compiles.
const GO_TESTING_SHIM: &str = r#"// SPDX-License-Identifier: Apache-2.0
// Generated by bhf (native Go lane): the stand-in for the standard `testing`
// package a project's native fuzz test is built against, so bhf's engine
// drives the test's f.Fuzz target. Do not edit.

package testing

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TB is the interface common to T, B and F.
type TB interface {
	Cleanup(func())
	Error(args ...any)
	Errorf(format string, args ...any)
	Fail()
	FailNow()
	Failed() bool
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Helper()
	Log(args ...any)
	Logf(format string, args ...any)
	Name() string
	Setenv(key, value string)
	Skip(args ...any)
	SkipNow()
	Skipf(format string, args ...any)
	Skipped() bool
	TempDir() string
}

type stopNow struct{}

type common struct {
	mu       sync.Mutex
	name     string
	failed   bool
	skipped  bool
	stopping bool
	messages []string
	stack    []byte
	cleanups []func()
	parent   *common
}

// stop ends the running test function, as runtime.Goexit ends a test's
// goroutine under go test: runGuarded recovers this panic, and only it.
func (c *common) stop() {
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()
	panic(stopNow{})
}

func (c *common) record(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.messages) < 16 {
		c.messages = append(c.messages, msg)
	}
}

func (c *common) markFailed() {
	c.mu.Lock()
	c.failed = true
	if c.stack == nil {
		c.stack = callerStack()
	}
	c.mu.Unlock()
	if c.parent != nil {
		c.parent.inherit(c)
	}
}

func (c *common) inherit(child *common) {
	c.mu.Lock()
	c.failed = true
	if c.stack == nil {
		c.stack = child.stack
	}
	c.messages = append(c.messages, child.messages...)
	c.mu.Unlock()
}

func (c *common) Cleanup(f func()) {
	c.mu.Lock()
	c.cleanups = append(c.cleanups, f)
	c.mu.Unlock()
}

func (c *common) runCleanups() {
	for {
		c.mu.Lock()
		n := len(c.cleanups)
		if n == 0 {
			c.mu.Unlock()
			return
		}
		f := c.cleanups[n-1]
		c.cleanups = c.cleanups[:n-1]
		c.mu.Unlock()
		f()
	}
}

func (c *common) Error(args ...any) { c.record(fmt.Sprintln(args...)); c.markFailed() }
func (c *common) Errorf(format string, args ...any) {
	c.record(fmt.Sprintf(format, args...))
	c.markFailed()
}
func (c *common) Fail()                             { c.markFailed() }
func (c *common) FailNow()                          { c.markFailed(); c.stop() }
func (c *common) Failed() bool                      { c.mu.Lock(); defer c.mu.Unlock(); return c.failed }
func (c *common) Fatal(args ...any)                 { c.Error(args...); c.stop() }
func (c *common) Fatalf(format string, args ...any) { c.Errorf(format, args...); c.stop() }
func (c *common) Helper()                           {}
func (c *common) Log(args ...any)                   {}
func (c *common) Logf(format string, args ...any)   {}
func (c *common) Name() string                      { return c.name }
func (c *common) Skip(args ...any)                  { c.SkipNow() }
func (c *common) Skipf(format string, args ...any)  { c.SkipNow() }
func (c *common) SkipNow() {
	c.mu.Lock()
	c.skipped = true
	c.mu.Unlock()
	c.stop()
}
func (c *common) Skipped() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.skipped }
func (c *common) Setenv(key, value string) {
	prev, had := os.LookupEnv(key)
	_ = os.Setenv(key, value)
	c.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}
func (c *common) TempDir() string {
	dir, err := os.MkdirTemp("", "bhf-go-fuzz-")
	if err != nil {
		c.Fatalf("TempDir: %v", err)
	}
	c.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
func (c *common) Chdir(dir string) {
	prev, err := os.Getwd()
	if err != nil || os.Chdir(dir) != nil {
		c.Fatalf("Chdir %s failed", dir)
	}
	c.Cleanup(func() { _ = os.Chdir(prev) })
}
func (c *common) Context() context.Context { return context.Background() }
func (c *common) Output() *os.File         { return os.Stderr }
func (c *common) Attr(key, value string)   {}

// T is the fuzz target's per-input test value.
type T struct{ common }

func (t *T) Parallel()                   {}
func (t *T) Deadline() (time.Time, bool) { return time.Time{}, false }
func (t *T) Run(name string, f func(t *T)) bool {
	sub := &T{common{name: t.name + "/" + name, parent: &t.common}}
	runGuarded(&sub.common, func() { f(sub) })
	return !sub.Failed()
}

// B is the benchmark value; a benchmark in a fuzz test's file only has to compile.
type B struct {
	common
	N int
}

func (b *B) ResetTimer()                         {}
func (b *B) StartTimer()                         {}
func (b *B) StopTimer()                          {}
func (b *B) ReportAllocs()                       {}
func (b *B) SetBytes(n int64)                    {}
func (b *B) SetParallelism(p int)                {}
func (b *B) ReportMetric(n float64, unit string) {}
func (b *B) Elapsed() time.Duration              { return 0 }
func (b *B) Loop() bool                          { return false }
func (b *B) Run(name string, f func(b *B)) bool  { return true }
func (b *B) RunParallel(body func(*PB))          {}

// PB iterates a parallel benchmark.
type PB struct{}

func (pb *PB) Next() bool { return false }

// M is a TestMain's argument; bhf never runs a TestMain.
type M struct{}

func (m *M) Run() int { return 0 }

// BenchmarkResult is what Benchmark returns.
type BenchmarkResult struct {
	N int
	T time.Duration
}

func Benchmark(f func(b *B)) BenchmarkResult { return BenchmarkResult{} }
func AllocsPerRun(runs int, f func()) float64 {
	for i := 0; i < runs; i++ {
		f()
	}
	return 0
}
func Short() bool       { return true }
func Verbose() bool     { return false }
func Testing() bool     { return true }
func CoverMode() string { return "" }
func Coverage() float64 { return 0 }
func Init()             {}

// F is the fuzz test's value: it collects the f.Add seeds, and its f.Fuzz
// runs bhf's inputs through the fuzz target.
type F struct {
	common
	seeds  [][]any
	target reflect.Value
	args   []reflect.Type
	loop   func(run func([]byte))
	ran    bool
}

func (f *F) Add(args ...any) {
	f.mu.Lock()
	f.seeds = append(f.seeds, args)
	f.mu.Unlock()
}

// Fuzz takes the fuzz target, a func(*T, ...) whose other arguments are of
// the types go test fuzzes ([]byte, string, bool, the integer types, float32
// and float64), and runs bhf's inputs through it, as go test -fuzz runs its
// own: the fuzz test's body resumes, and its deferred calls run, only after
// the last input.
func (f *F) Fuzz(ff any) {
	v := reflect.ValueOf(ff)
	ty := v.Type()
	if ty.Kind() != reflect.Func || ty.NumIn() < 1 || ty.In(0) != reflect.TypeOf((*T)(nil)) {
		f.Fatalf("f.Fuzz takes a func(*testing.T, ...), not %v", ty)
	}
	var args []reflect.Type
	for i := 1; i < ty.NumIn(); i++ {
		if !supported(ty.In(i)) {
			f.Fatalf("f.Fuzz argument %d has a type go test does not fuzz: %v", i, ty.In(i))
		}
		args = append(args, ty.In(i))
	}
	f.target, f.args = v, args
	if f.loop != nil && !f.ran {
		f.ran = true
		f.loop(f.runInput)
	}
}

func supported(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Slice:
		return t.Elem().Kind() == reflect.Uint8
	case reflect.String, reflect.Bool, reflect.Float32, reflect.Float64,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	}
	return false
}

// runGuarded runs body, absorbing the panic FailNow and SkipNow stop it
// with, then the cleanups. Any other panic is left alone, never recovered
// and raised again, so it reaches the harness with the target's frames on
// top of its stack: it is a finding.
func runGuarded(c *common, body func()) {
	defer c.runCleanups()
	defer func() {
		c.mu.Lock()
		stopping := c.stopping
		c.mu.Unlock()
		if stopping {
			recover()
		}
	}()
	body()
}

// shimPackage is this package's import path, whose frames callerStack drops.
var shimPackage = reflect.TypeOf(common{}).PkgPath()

// callerStack is the goroutine's stack without this package's frames (and
// runtime/debug.Stack's), so a failure reported through *T is placed at the
// target's code that reported it.
func callerStack() []byte {
	lines := strings.Split(string(debug.Stack()), "\n")
	out := lines[:1]
	for i := 1; i+1 < len(lines); i += 2 {
		fn := lines[i]
		if strings.HasPrefix(fn, shimPackage+".") || strings.HasPrefix(fn, "runtime/debug.") {
			continue
		}
		out = append(out, fn, lines[i+1])
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// OnExit is called before an input that failed ends the process.
var OnExit = func() {}

// runInput decodes one input into the fuzz target's arguments and calls it.
// A failure the target reports through its *T (t.Error, t.Fatal) is a
// finding, as it is to go test.
func (f *F) runInput(data []byte) {
	t := &T{common{name: f.name}}
	in := make([]reflect.Value, 1+len(f.args))
	in[0] = reflect.ValueOf(t)
	c := &cursor{d: data}
	order, rest := layout(f.args)
	for _, i := range order {
		in[1+i] = c.decode(f.args[i], i == rest)
	}
	runGuarded(&t.common, func() { f.target.Call(in) })
	if t.Failed() {
		os.Stderr.WriteString("== bhf go finding: fuzz target " + f.name + " failed: " +
			strings.TrimSpace(strings.Join(t.messages, " ")) + "\n")
		os.Stderr.Write(t.stack)
		_ = os.Stderr.Sync()
		OnExit()
		os.Exit(86)
	}
}

// BhfMain runs the fuzz test fn in dir, the directory go test runs it in.
// Its f.Fuzz hands loop the function that runs one input. With seedDir set it
// runs no input: it writes the fuzz test's starting inputs there
// ([F.writeSeeds]) and exits. A fuzz test that fails, skips or never reaches
// f.Fuzz stops the harness with exit status 3.
func BhfMain(name string, fn func(*F), dir, corpus, seedDir string, loop func(run func([]byte))) {
	f := &F{common: common{name: name}}
	if seedDir == "" {
		f.loop = loop
	}
	if dir != "" {
		_ = os.Chdir(dir)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(stopNow); !ok {
					setupFailed(name, fmt.Sprintf("panicked: %v", r))
				}
			}
		}()
		fn(f)
	}()
	switch {
	case f.ran:
		return
	case f.failed:
		setupFailed(name, "failed: "+strings.TrimSpace(strings.Join(f.messages, " ")))
	case f.skipped:
		setupFailed(name, "skipped itself")
	case !f.target.IsValid():
		setupFailed(name, "never called f.Fuzz")
	}
	if err := f.writeSeeds(seedDir, corpus); err != nil {
		setupFailed(name, "could not write its seeds: "+err.Error())
	}
	os.Exit(0)
}

func setupFailed(name, why string) {
	os.Stderr.WriteString("== bhf go fuzz test setup: " + name + " " + why + "\n")
	os.Exit(3)
}

// layout is where the arguments are in an input, the same as in one of bhf's
// generated Go harnesses: the last []byte, or without one the last string,
// takes the rest of the input, behind all others, which are in their order; any
// other one has its
// length before it, in one byte or, from 128 on, two; a bool or byte is one
// byte, every other integer 8 bytes and a float the 8 bytes of a float64,
// little-endian; zero when the input runs out. It gives the order and the
// argument that takes the rest, or -1.
func layout(args []reflect.Type) (order []int, rest int) {
	rest = -1
	for i, ty := range args {
		kind := ty.Kind()
		bytes := kind == reflect.Slice
		if bytes || kind == reflect.String && (rest < 0 || args[rest].Kind() == reflect.String) {
			rest = i
		}
	}
	for i := range args {
		if i != rest {
			order = append(order, i)
		}
	}
	if rest >= 0 {
		order = append(order, rest)
	}
	return order, rest
}

// The most bytes of an argument that does not take the rest.
const longestField = 1<<15 - 1

type cursor struct {
	d []byte
	p int
}

func (c *cursor) u8() byte {
	if c.p < len(c.d) {
		v := c.d[c.p]
		c.p++
		return v
	}
	return 0
}

func (c *cursor) u64() uint64 {
	var v uint64
	for i := 0; i < 8 && c.p < len(c.d); i++ {
		v |= uint64(c.d[c.p]) << (8 * uint(i))
		c.p++
	}
	return v
}

func (c *cursor) bytes(rest bool) []byte {
	n := len(c.d) - c.p
	if !rest {
		n = int(c.u8())
		if n >= 0x80 {
			n = (n&0x7f)<<8 | int(c.u8())
		}
		if rem := len(c.d) - c.p; n > rem {
			n = rem
		}
	}
	r := append([]byte(nil), c.d[c.p:c.p+n]...)
	c.p += n
	return r
}

func (c *cursor) decode(ty reflect.Type, rest bool) reflect.Value {
	v := reflect.New(ty).Elem()
	switch ty.Kind() {
	case reflect.Slice:
		v.SetBytes(c.bytes(rest))
	case reflect.String:
		v.SetString(string(c.bytes(rest)))
	case reflect.Bool:
		v.SetBool(c.u8()&1 == 1)
	case reflect.Uint8:
		v.SetUint(uint64(c.u8()))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(c.u64()))
	case reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		v.SetUint(c.u64())
	case reflect.Float32, reflect.Float64:
		v.SetFloat(math.Float64frombits(c.u64()))
	}
	return v
}

func encode(args []reflect.Type, values []any) ([]byte, bool) {
	if len(values) != len(args) {
		return nil, false
	}
	var out []byte
	put := func(v uint64) {
		for i := 0; i < 8; i++ {
			out = append(out, byte(v>>(8*uint(i))))
		}
	}
	order, rest := layout(args)
	for _, i := range order {
		ty := args[i]
		rv := reflect.ValueOf(values[i])
		if !rv.IsValid() || rv.Type() != ty && !rv.Type().ConvertibleTo(ty) {
			return nil, false
		}
		rv = rv.Convert(ty)
		switch ty.Kind() {
		case reflect.Slice, reflect.String:
			var b []byte
			if ty.Kind() == reflect.String {
				b = []byte(rv.String())
			} else {
				b = rv.Bytes()
			}
			if i != rest {
				if len(b) > longestField {
					b = b[:longestField]
				}
				if len(b) >= 0x80 {
					out = append(out, 0x80|byte(len(b)>>8))
				}
				out = append(out, byte(len(b)))
			}
			out = append(out, b...)
		case reflect.Bool:
			if rv.Bool() {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		case reflect.Uint8:
			out = append(out, byte(rv.Uint()))
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			put(uint64(rv.Int()))
		case reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			put(rv.Uint())
		case reflect.Float32, reflect.Float64:
			put(math.Float64bits(rv.Float()))
		default:
			return nil, false
		}
	}
	return out, true
}

// writeSeeds writes the fuzz test's starting inputs to dir in the input
// layout: each f.Add, then each file of its seed corpus (testdata/fuzz/<Name>,
// in the `go test fuzz v1` encoding), and how many it wrote and could not
// use to dir.txt.
func (f *F) writeSeeds(dir, corpus string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	written, skipped := 0, 0
	for i, seed := range f.seeds {
		b, ok := encode(f.args, seed)
		if !ok {
			skipped++
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("add-%04d", i)), b, 0o644); err != nil {
			return err
		}
		written++
	}
	if corpus != "" {
		entries, _ := os.ReadDir(corpus)
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.Type().IsRegular() {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(corpus, name))
			if err != nil {
				skipped++
				continue
			}
			values, err := parseCorpusFile(raw)
			var b []byte
			ok := err == nil
			if ok {
				b, ok = encode(f.args, values)
			}
			if !ok {
				skipped++
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, "corpus-"+name), b, 0o644); err != nil {
				return err
			}
			written++
		}
	}
	return os.WriteFile(dir+".txt", []byte(fmt.Sprintf("%d %d\n", written, skipped)), 0o644)
}

// parseCorpusFile reads a seed corpus file in the encoding go test writes:
// a `go test fuzz v1` line, then one Go expression per value.
func parseCorpusFile(raw []byte) ([]any, error) {
	lines := strings.Split(string(raw), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "go test fuzz v1" {
		return nil, fmt.Errorf("not a go test fuzz v1 file")
	}
	var values []any
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		v, err := parseCorpusValue(line)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, nil
}

func parseCorpusValue(line string) (any, error) {
	expr, err := parser.ParseExpr(line)
	if err != nil {
		return nil, err
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil, fmt.Errorf("expected a call: %s", line)
	}
	arg := call.Args[0]
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		pkg, _ := sel.X.(*ast.Ident)
		lit, ok := arg.(*ast.BasicLit)
		if pkg == nil || pkg.Name != "math" || !ok || lit.Kind != token.INT {
			return nil, fmt.Errorf("unsupported value: %s", line)
		}
		bits, err := strconv.ParseUint(lit.Value, 0, 64)
		if err != nil {
			return nil, err
		}
		switch sel.Sel.Name {
		case "Float64frombits":
			return math.Float64frombits(bits), nil
		case "Float32frombits":
			return math.Float32frombits(uint32(bits)), nil
		}
		return nil, fmt.Errorf("unsupported value: %s", line)
	}
	var typ string
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		typ = fun.Name
	case *ast.ArrayType:
		if id, ok := fun.Elt.(*ast.Ident); ok && fun.Len == nil && (id.Name == "byte" || id.Name == "uint8") {
			typ = "[]byte"
		}
	}
	if id, ok := arg.(*ast.Ident); ok && typ == "bool" && (id.Name == "true" || id.Name == "false") {
		return id.Name == "true", nil
	}
	negative := false
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		negative = true
		arg = u.X
	}
	lit, ok := arg.(*ast.BasicLit)
	if !ok {
		return nil, fmt.Errorf("unsupported value: %s", line)
	}
	text := lit.Value
	if negative {
		text = "-" + text
	}
	switch typ {
	case "[]byte", "string":
		if lit.Kind != token.STRING {
			return nil, fmt.Errorf("expected a string: %s", line)
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return nil, err
		}
		if typ == "string" {
			return s, nil
		}
		return []byte(s), nil
	case "byte", "uint8", "rune", "int32":
		if lit.Kind == token.CHAR {
			r, _, _, err := strconv.UnquoteChar(lit.Value[1:len(lit.Value)-1], '\'')
			if err != nil {
				return nil, err
			}
			if typ == "byte" || typ == "uint8" {
				return byte(r), nil
			}
			return r, nil
		}
	}
	switch typ {
	case "int", "int8", "int16", "int32", "int64", "rune":
		n, err := strconv.ParseInt(text, 0, 64)
		if err != nil {
			return nil, err
		}
		return convertInt(typ, n), nil
	case "uint", "uint8", "byte", "uint16", "uint32", "uint64", "uintptr":
		n, err := strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, err
		}
		return convertUint(typ, n), nil
	case "float32", "float64":
		x, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, err
		}
		if typ == "float32" {
			return float32(x), nil
		}
		return x, nil
	}
	return nil, fmt.Errorf("unsupported value: %s", line)
}

func convertInt(typ string, n int64) any {
	switch typ {
	case "int8":
		return int8(n)
	case "int16":
		return int16(n)
	case "int32", "rune":
		return int32(n)
	case "int64":
		return n
	}
	return int(n)
}

func convertUint(typ string, n uint64) any {
	switch typ {
	case "uint8", "byte":
		return uint8(n)
	case "uint16":
		return uint16(n)
	case "uint32":
		return uint32(n)
	case "uint64":
		return n
	case "uintptr":
		return uintptr(n)
	}
	return uint(n)
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn func(name: &str, params: &[(&str, &str)], method: bool) -> GoFunc {
        GoFunc {
            name: name.to_owned(),
            line: 1,
            package: "p".to_owned(),
            is_exported: true,
            is_method: method,
            receiver_type: None,
            params: params
                .iter()
                .map(|(n, t)| GoParam {
                    name: (*n).to_owned(),
                    ty: (*t).to_owned(),
                })
                .collect(),
            returns: None,
        }
    }

    fn plain(f: &GoFunc) -> Result<GoCall, String> {
        generate_call(f, None, None, false)
    }

    #[test]
    fn generates_typed_call_for_bytes() {
        let call = plain(&func("ParseRecord", &[("data", "[]byte")], false)).unwrap();
        assert!(call.body.contains("a0 := c.rest()"));
        assert!(call
            .body
            .contains("bhfMarkTargetEntry()\n\ttgt.ParseRecord(a0)"));
        assert!(call.body.contains("tgt.ParseRecord(a0)"));
        assert!(call.forced_detail.is_none(), "nothing synthesized");
    }

    /// The last parameter with data takes all that the others leave, wherever it
    /// stands, so that a file of the target's format is an input as it is.
    #[test]
    fn the_last_data_parameter_takes_the_rest_behind_all_others() {
        let call = plain(&func("Decode", &[("s", "string"), ("n", "int")], false)).unwrap();
        assert!(
            call.body
                .contains("a1 := int(c.i64())\n\ta0 := string(c.rest())\n"),
            "{}",
            call.body
        );
        assert!(call.body.contains("tgt.Decode(a0, a1)"));

        let call = plain(&func(
            "Merge",
            &[
                ("name", "string"),
                ("r", "io.Reader"),
                ("doc", "[]byte"),
                ("strict", "bool"),
            ],
            false,
        ))
        .unwrap();
        assert!(
            call.body.contains(
                "a0 := string(c.bytesField())\n\ta1 := bytes.NewReader(c.bytesField())\n\t\
                 a3 := (c.u8()&1 == 1)\n\ta2 := c.rest()\n"
            ),
            "{}",
            call.body
        );
        assert!(call.body.contains("tgt.Merge(a0, a1, a2, a3)"));
        // Bytes and streams come before a string, and that before a value of any type.
        for (params, rest) in [
            (
                [("src", "[]byte"), ("filename", "string")],
                "a0 := c.rest()",
            ),
            (
                [("r", "io.Reader"), ("v", "any")],
                "a0 := bytes.NewReader(c.rest())",
            ),
            ([("text", "string"), ("v", "any")], "a0 := string(c.rest())"),
            (
                [("v", "any"), ("to", "*bytes.Buffer")],
                "a0 := append([]byte(nil), c.rest()...)",
            ),
        ] {
            let call = plain(&func("Load", &params, false)).unwrap();
            assert!(
                call.body.contains("c.bytesField()") && call.body.contains(rest),
                "{}",
                call.body
            );
        }
        for (ty, expr) in [
            ("[]string", "bhfArgs(c.rest())"),
            ("io.ReadCloser", "io.NopCloser(bytes.NewReader(c.rest()))"),
            ("[]rune", "[]rune(string(c.rest()))"),
        ] {
            let call = plain(&func("F", &[("v", ty)], false)).unwrap();
            assert!(call.body.contains(&format!("a0 := {expr}\n")), "{ty}");
        }
    }

    /// A receiver is made by its type's constructor, from the input where it takes
    /// one, and then the method reads on until there is no more.
    #[test]
    fn a_method_is_called_on_what_the_constructor_makes_of_the_input() {
        let source = "package p\n\
             func NewDecoderSize(r io.Reader, size int) *Decoder { return nil }\n\
             func NewDecoder(r io.Reader) *Decoder { return nil }\n\
             func (d *Decoder) Decode(v any) error { return nil }\n\
             func (d *Decoder) ReadAt(p []byte, off int64) (int, error) { return 0, nil }\n\
             func (d *Decoder) Load() error { return nil }\n\
             func NewScanner(depth uint16, src string) (s Scanner, err error) { return }\n\
             func (s *Scanner) Next() (Token, bool) { return 0, false }\n\
             func (s *Scanner) Read(p []byte) (n int, err error) { return 0, nil }\n\
             func (s *Scanner) Peek() Token { return 0 }\n\
             func (s *Scanner) NextToken() Token { return 0 }\n\
             func NewChecker(depth int) *Checker { return nil }\n\
             func (c *Checker) Check(doc []byte) error { return nil }\n\
             func NewDialer(d net.Dialer) *Dialer { return nil }\n\
             func (d *Dialer) Next() error { return nil }\n\
             func NewApp(name, help string) *App { return nil }\n\
             func (a *App) Run(args []string) error { return nil }\n";
        let functions = go_parser::parse_go_functions(source).unwrap();
        let call = |name: &str| {
            let target = functions
                .iter()
                .find(|f| f.name == name && f.is_method)
                .unwrap();
            let receiver = receiver_synthesis(target, &functions, false).unwrap();
            generate_call(target, receiver.as_ref(), None, false).unwrap()
        };
        let own = "\tr0 := string(c.bytesField())\n\tr1 := string(c.bytesField())\n\
                   \ta0 := bhfArgs(c.rest())\n";
        assert!(call("Run").body.contains(own), "{}", call("Run").body);
        let decode = call("Decode");
        assert_eq!(
            decode.body,
            "\ta0 := new(interface{})\n\
             \tr0 := bytes.NewReader(c.rest())\n\
             \trecv := tgt.NewDecoder(r0)\n\
             \tif recv == nil {\n\t\treturn\n\t}\n\
             \tbhfMarkTargetEntry()\n\
             \tfor step := 0; step < 256; step++ {\n\
             \t\tif err := recv.Decode(a0); err != nil {\n\t\t\tbreak\n\t\t}\n\
             \t}\n"
        );
        assert_eq!(decode.layout.unwrap().seed_prefix_len(), None);
        let next = call("Next");
        assert_eq!(
            next.body,
            "\tr0 := uint16(c.u8())\n\
             \tr1 := string(c.rest())\n\
             \trecv, err := tgt.NewScanner(r0, r1)\n\
             \tif err != nil {\n\t\treturn\n\t}\n\
             \tbhfMarkTargetEntry()\n\
             \tfor step := 0; step < 256; step++ {\n\
             \t\tif _, more := (&recv).Next(); !more {\n\t\t\tbreak\n\t\t}\n\
             \t}\n"
        );
        assert_eq!(next.layout.unwrap().seed_prefix_len(), Some(1));
        // The bytes of `Read` are where the data goes to.
        let read = call("Read").body;
        assert!(
            read.contains("a0 := make([]byte, 512)\n")
                && read.contains("if _, err := (&recv).Read(a0); err != nil {"),
            "{read}"
        );
        assert!(call("NextToken")
            .body
            .contains("{\n\t\t(&recv).NextToken()\n\t}\n"));
        // One that does not read on is called once, and so is one with its own data.
        assert!(call("Peek").body.ends_with("()\n\t(&recv).Peek()\n"));
        assert!(call("Load").body.ends_with("()\n\trecv.Load()\n"));
        let read_at = call("ReadAt").body;
        assert!(
            read_at.starts_with("\ta0 := make([]byte, 512)\n\ta1 := int64(c.u8())\n")
                && read_at.ends_with("()\n\trecv.ReadAt(a0, a1)\n"),
            "{read_at}"
        );
        let check = call("Check").body;
        assert_eq!(
            check,
            "\tr0 := int(c.u8())\n\ta0 := c.rest()\n\trecv := tgt.NewChecker(r0)\n\
             \tif recv == nil {\n\t\treturn\n\t}\n\
             \tbhfMarkTargetEntry()\n\trecv.Check(a0)\n"
        );
        let dialer = functions
            .iter()
            .find(|f| f.receiver_type.as_deref() == Some("*Dialer"))
            .unwrap();
        assert!(receiver_synthesis(dialer, &functions, false).is_err());
    }

    /// A method that fills a buffer has nothing to put there when nothing gives its
    /// receiver data.
    #[test]
    fn a_read_from_what_has_no_data_is_refused() {
        let source = "package p\n\
             func NewClock(step int) *Clock { return nil }\n\
             func (c *Clock) Read(p []byte) (int, error) { return 0, nil }\n\
             func (c *Clock) Write(p []byte) (int, error) { return 0, nil }\n";
        let functions = go_parser::parse_go_functions(source).unwrap();
        let call = |name: &str, force| {
            let target = functions.iter().find(|f| f.name == name).unwrap();
            let receiver = receiver_synthesis(target, &functions, force).unwrap();
            generate_call(target, receiver.as_ref(), None, force)
        };
        let refused = call("Read", false).err().unwrap();
        assert!(refused.contains("only fills a buffer"), "{refused}");
        assert!(call("Read", true).is_ok());
        assert!(call("Write", false).is_ok());
    }

    /// An `io.ReaderAt` has no end of its own: a wrong size is no file.
    #[test]
    fn the_size_of_a_reader_is_its_size() {
        let params = [("r", "io.ReaderAt"), ("size", "int64"), ("strict", "bool")];
        let call = plain(&func("Open", &params, false)).unwrap();
        assert_eq!(
            call.body,
            "\ta2 := (c.u8()&1 == 1)\n\
             \ta0 := bytes.NewReader(c.rest())\n\
             \ta1 := int64(a0.Size())\n\
             \tbhfMarkTargetEntry()\n\ttgt.Open(a0, a1, a2)\n"
        );
        assert_eq!(call.layout.unwrap().seed_prefix_len(), Some(1));
        for (name, ty) in [("depth", "int"), ("size", "uint8")] {
            let call = plain(&func("Open", &[("r", "io.ReaderAt"), (name, ty)], false)).unwrap();
            assert!(!call.body.contains(".Size()"), "{name} {ty}: {}", call.body);
        }
    }

    /// What a sibling feeds has its input from there, so its constructor is the one
    /// that takes none, and a function that only writes has no input at all.
    #[test]
    fn a_method_that_is_fed_has_no_data_from_its_constructor() {
        let source = "package p\n\
             func NewParser(src string) *Parser { return nil }\n\
             func NewEmptyParser() *Parser { return nil }\n\
             func (p *Parser) SetInput(src []byte) {}\n\
             func (p *Parser) Parse() error { return nil }\n\
             func Dump(w io.Writer, on context.Context) {}\n\
             func Render(w io.Writer, page []byte) {}\n";
        let functions = go_parser::parse_go_functions(source).unwrap();
        let named = |name: &str| functions.iter().find(|f| f.name == name).unwrap();
        let parse = named("Parse");
        let feeder = target_rank::go_rank::find_stateful_byte_feeder(parse, &functions);
        let receiver = receiver_synthesis(parse, &functions, false).unwrap();
        let body = generate_call(parse, receiver.as_ref(), feeder, false)
            .unwrap()
            .body;
        assert_eq!(
            body,
            "\trecv := tgt.NewEmptyParser()\n\tstateInput := c.rest()\n\
             \trecv.SetInput(stateInput)\n\tbhfMarkTargetEntry()\n\trecv.Parse()\n"
        );
        let refused = generate_call(named("Dump"), None, None, false)
            .err()
            .unwrap();
        assert!(refused.contains("`io.Writer`"), "{refused}");
        let render = generate_call(named("Render"), None, None, false)
            .unwrap()
            .body;
        assert!(
            render.contains("a0 := io.Discard\n\ta1 := c.rest()\n"),
            "{render}"
        );
    }

    /// The layout says where the arguments are, so that a seed gets the bytes of
    /// the others in front of it, and the engine numbers to try in them.
    #[test]
    fn the_layout_of_an_input_is_described() {
        let layout = |params: &[(&str, &str)]| {
            plain(&func("Unmarshal", params, false))
                .unwrap()
                .layout
                .expect("a layout")
        };
        let mixed = layout(&[
            ("doc", "[]byte"),
            ("depth", "uint16"),
            ("strict", "bool"),
            ("out", "any"),
            ("scale", "float64"),
        ]);
        assert_eq!(mixed.seed_prefix_len(), Some(8 + 1 + 8));
        let described: Vec<_> = mixed
            .steps
            .iter()
            .map(|step| match step {
                LayoutStep::Param(p) => (
                    p.name.as_str(),
                    p.input.as_str(),
                    p.decoder.as_str(),
                    p.width,
                    p.static_decode,
                ),
                _ => ("", "", "", None, false),
            })
            .collect();
        assert_eq!(
            described,
            [
                ("depth", "cursor", "scalar", Some(8), true),
                ("strict", "cursor", "scalar", Some(1), true),
                ("out", "none", "other", None, false),
                ("scale", "cursor", "scalar", Some(8), false),
                ("", "", "", None, false),
                ("doc", "remainder", "input_buffer", None, true),
            ]
        );
        // Nothing before the data: a seed is an input as it is.
        assert_eq!(
            layout(&[("in", "[]byte"), ("out", "interface{}")]).seed_prefix_len(),
            None
        );
        // A string before it is left empty.
        assert_eq!(
            layout(&[("name", "string"), ("r", "io.Reader")]).seed_prefix_len(),
            Some(1)
        );
        // Not all there is to the decoding: a document for the one, all of the input
        // for the other.
        for params in [
            &[("m", "map[string]int")][..],
            &[("data", "[]byte"), ("opts", "map[string]int")],
        ] {
            assert!(plain(&func("F", params, false)).unwrap().layout.is_none());
        }
    }

    #[test]
    fn plain_map_parameter_is_json_driven() {
        let call = plain(&func("F", &[("m", "map[string]int")], false)).unwrap();
        // `null` is no map that the target made.
        let read = "json.Unmarshal(data, &a0); err != nil || a0 == nil { return }";
        assert!(call.body.contains(read), "{}", call.body);
        assert_eq!(call.json_seed_tokens, vec![r#"{"k":1}"#]);
        assert_eq!(call.structured_seed_inputs, vec![r#"{"k":1}"#]);
    }

    #[test]
    fn raw_bytes_and_json_map_get_independent_seed_fields() {
        let call = plain(&func(
            "Render",
            &[("data", "[]byte"), ("opts", "map[string]int")],
            false,
        ))
        .unwrap();
        assert!(call.body.contains("a0 := c.bytesField()"));
        assert!(call.body.contains("json.Unmarshal(c.rest(), &a1)"));
        for seed in &call.structured_seed_inputs {
            let bytes = seed.as_bytes();
            let raw_len = bytes[0] as usize;
            let json = &bytes[1 + raw_len..];
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(json).unwrap(),
                serde_json::json!({"k": 1})
            );
        }
        assert!(call
            .structured_seed_inputs
            .iter()
            .any(|seed| seed.as_bytes()[1] == b'{'));
    }

    #[test]
    fn plain_exported_struct_is_json_driven_with_a_valid_dictionary_seed() {
        let source = r#"
package parser
type Child struct { Name string }
type Request struct {
    Magic string
    Count int
    Child *Child
    Values []int
    Labels map[string]string
}
func ParseRequest(req *Request) {}
"#;
        let types = parse_go_data_types(source).unwrap();
        let methods = parse_go_functions(source).unwrap();
        let target = methods
            .iter()
            .find(|method| method.name == "ParseRequest")
            .unwrap();
        let call = generate_call_with_data_types(target, None, None, &types, &methods, false)
            .expect("simple data structs have a safe JSON decoder");
        assert!(call.body.contains("var a0 *tgt.Request"), "{}", call.body);
        assert!(
            call.body
                .contains("json.Unmarshal(data, &a0); err != nil || a0 == nil { return }"),
            "malformed JSON must return before calling the target: {}",
            call.body
        );
        assert!(
            call.body.find("json.Unmarshal").unwrap() < call.body.find("tgt.ParseRequest").unwrap()
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&call.json_seed_tokens[0]).unwrap(),
            serde_json::json!({
                "magic": "A", "count": 1, "child": {"name": "A"},
                "values": [1], "labels": {"k": "A"}
            })
        );
        assert!(call.forced_detail.is_none());
    }

    /// A document is an input as it is, whatever is beside it: numbers follow it, and
    /// where another parameter has the data a struct is what the target fills.
    #[test]
    fn a_struct_beside_other_parameters_leaves_the_document_whole() {
        let source = "package parser\n\
             type Request struct { Name string }\n\
             func Build(req *Request, depth int, on bool) {}\n\
             func Apply(req Request, names map[string]string, n uint8) {}\n\
             func Decode(into *Request, doc string) error { return nil }\n\
             func Unmarshal(doc []byte, into *Request) error { return nil }\n\
             func ReadInto(all map[string]Request, one Request, r io.Reader) {}\n";
        let types = parse_go_data_types(source).unwrap();
        let functions = parse_go_functions(source).unwrap();
        for (name, body) in [
            (
                "Build",
                "\tdoc := json.NewDecoder(bytes.NewReader(data))\n\
                 \tvar a0 *tgt.Request\n\
                 \tif err := doc.Decode(&a0); err != nil || a0 == nil { return }\n\
                 \tc.p = int(doc.InputOffset())\n\
                 \ta1 := int(c.i64())\n\ta2 := (c.u8()&1 == 1)\n",
            ),
            (
                "Apply",
                "\tdoc := json.NewDecoder(bytes.NewReader(data))\n\
                 \tvar a0 tgt.Request\n\
                 \tif err := doc.Decode(&a0); err != nil { return }\n\
                 \tc.p = int(doc.InputOffset())\n\
                 \tvar a1 map[string]string\n\
                 \tif err := json.Unmarshal(data[:c.p], &a1); err != nil || a1 == nil { return }\n\
                 \ta2 := c.u8()\n",
            ),
            (
                "Decode",
                "\ta0 := new(tgt.Request)\n\ta1 := string(c.rest())\n",
            ),
            ("Unmarshal", "\ta1 := new(tgt.Request)\n\ta0 := c.rest()\n"),
            (
                "ReadInto",
                "\ta0 := map[string]tgt.Request{}\n\tvar a1 tgt.Request\n\
                 \ta2 := bytes.NewReader(c.rest())\n",
            ),
        ] {
            let target = functions.iter().find(|f| f.name == name).unwrap();
            let call = generate_call_with_data_types(target, None, None, &types, &functions, false)
                .unwrap();
            let (decoded, _) = call.body.split_once("\tbhfMarkTargetEntry()\n").unwrap();
            assert_eq!(decoded, body, "{name}");
        }
    }

    #[test]
    fn structured_go_examples_are_loaded_as_starting_inputs() {
        let output = tempfile::tempdir().unwrap();
        let examples = vec![r#"{"wire_code":1}"#.to_owned()];
        write_structured_seed_inputs(output.path(), &examples).unwrap();
        assert_eq!(
            load_structured_seed_inputs(output.path()).unwrap(),
            vec![br#"{"wire_code":1}"#.to_vec()]
        );
        write_structured_seed_inputs(output.path(), &[]).unwrap();
        assert!(load_structured_seed_inputs(output.path())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn data_struct_decoder_rejects_private_state_custom_json_and_unknown_handles() {
        let private_source = "package p\ntype Request struct { Name string; hidden int }\n";
        let private_types = parse_go_data_types(private_source).unwrap();
        let target = func("Parse", &[("request", "*Request")], false);
        assert!(
            generate_call_with_data_types(&target, None, None, &private_types, &[], false).is_err()
        );

        let custom_source = "package p\ntype Request struct { Name string }\nfunc (r *Request) UnmarshalJSON([]byte) error { return nil }\n";
        let custom_types = parse_go_data_types(custom_source).unwrap();
        let custom_methods = parse_go_functions(custom_source).unwrap();
        assert!(generate_call_with_data_types(
            &target,
            None,
            None,
            &custom_types,
            &custom_methods,
            false,
        )
        .is_err());

        let logger = func("Parse", &[("logger", "*zap.Logger")], false);
        assert!(generate_call_with_data_types(&logger, None, None, &[], &[], false).is_err());

        let text_source = "package p\ntype Request struct { Name string }\nfunc (r *Request) UnmarshalText([]byte) error { return nil }\n";
        let text_types = parse_go_data_types(text_source).unwrap();
        let text_methods = parse_go_functions(text_source).unwrap();
        assert!(generate_call_with_data_types(
            &target,
            None,
            None,
            &text_types,
            &text_methods,
            false,
        )
        .is_err());
    }

    #[test]
    fn data_decoder_allows_only_plain_recursively_proven_field_types() {
        let safe = parse_go_data_types(
            "package p\ntype Child struct { Name string }\ntype Request struct { Child *Child; Labels map[string][]int }\n",
        )
        .unwrap();
        assert!(is_plain_json_parameter(
            "*Request",
            &safe,
            &[],
            &mut Vec::new()
        ));

        for unsafe_type in [
            "type Request struct { Value interface{} }",
            "type Request struct { Value chan int }",
            "type Request struct { Value func() }",
            "type Request struct { Value map[int]string }",
            "type Request struct { Child }",
        ] {
            let source = format!("package p\n{unsafe_type}\n");
            let types = parse_go_data_types(&source).unwrap();
            assert!(
                !is_plain_json_parameter("Request", &types, &[], &mut Vec::new()),
                "unsafe shape unexpectedly accepted: {unsafe_type}"
            );
        }
    }

    #[test]
    fn interface_param_synthesized_as_unmarshal_target() {
        // `Unmarshal(in []byte, out interface{})` — the canonical Go parser API — is
        // now fuzzable: the interface{} out-param becomes a fresh *interface{}.
        let call = plain(&func(
            "Unmarshal",
            &[("in", "[]byte"), ("out", "interface{}")],
            false,
        ))
        .unwrap();
        assert!(call.body.contains("a0 := c.rest()"));
        assert!(call.body.contains("a1 := new(interface{})"));
        assert!(call.body.contains("tgt.Unmarshal(a0, a1)"));
        // `any` (the Go 1.18 alias) works too.
        let anycall = plain(&func("Decode", &[("data", "[]byte"), ("v", "any")], false)).unwrap();
        assert!(anycall.body.contains("a1 := new(interface{})"));
    }

    #[test]
    fn forced_undrivable_param_becomes_its_zero_value() {
        // The largest residual Go blocker: a parameter no decoder covers. Unforced it
        // is still a clean skip (asserted above); forced it is the type's zero value,
        // qualified into the harness package.
        let target = func(
            "Render",
            &[("data", "[]byte"), ("opts", "map[string]Option")],
            false,
        );
        let call = generate_call(&target, None, None, true).unwrap();
        assert!(
            call.body.contains("var z1 map[string]tgt.Option"),
            "{}",
            call.body
        );
        assert!(call.body.contains("a1 := z1"), "{}", call.body);
        assert!(call.body.contains("tgt.Render(a0, a1)"), "{}", call.body);
        let detail = call.forced_detail.expect("forced params are recorded");
        assert!(detail.contains("opts"), "{detail}");
    }

    #[test]
    fn forced_method_is_called_on_an_addressable_zero_receiver() {
        // 23 of the residual Go targets are methods. A nil `*T` would panic the moment
        // the method touched a field — our fault — so the receiver is a zero VALUE
        // whose address satisfies both a pointer and a value receiver.
        let mut method = func("Feed", &[("data", "[]byte")], true);
        method.receiver_type = Some("*Decoder".to_owned());
        assert!(
            receiver_synthesis(&method, &[], false).is_err(),
            "with no constructor to find, unforced is still a clean skip"
        );
        let receiver = receiver_synthesis(&method, &[], true).unwrap().unwrap();
        let call = generate_call(&method, Some(&receiver), None, true).unwrap();
        assert!(call.body.contains("var recv tgt.Decoder"), "{}", call.body);
        assert!(call.body.contains("(&recv).Feed(a0)"), "{}", call.body);
        assert!(
            call.forced_detail.is_some(),
            "receiver is recorded as forced"
        );
    }

    /// A sibling `func NewT() *T` is what a human would call, and the value is
    /// REAL — so the target needs no `--force` and its findings are not floored.
    /// `GoFunc` carried no result type until now, so a constructor could not be
    /// told from any other no-arg function and every method target demanded force.
    #[test]
    fn a_sibling_constructor_gives_a_real_receiver_without_force() {
        let mut method = func("Feed", &[("data", "[]byte")], true);
        method.receiver_type = Some("*Decoder".to_owned());

        let mut ctor = func("NewDecoder", &[], false);
        ctor.returns = Some("*Decoder".to_owned());
        let receiver = receiver_synthesis(&method, std::slice::from_ref(&ctor), false)
            .expect("a constructor makes this drivable unforced")
            .expect("a method has a receiver");
        assert!(receiver.forced.is_none(), "a real value is not forced");
        let call = generate_call(&method, Some(&receiver), None, false).unwrap();
        assert!(
            call.body.contains("recv := tgt.NewDecoder()"),
            "{}",
            call.body
        );
        // Already a pointer: no extra address-of.
        assert!(call.body.contains("recv.Feed(a0)"), "{}", call.body);
        assert!(call.forced_detail.is_none(), "{:?}", call.forced_detail);

        // A VALUE-returning constructor needs its address so a pointer-receiver
        // method is still callable.
        let mut by_value = func("NewDecoder", &[], false);
        by_value.returns = Some("Decoder".to_owned());
        let receiver = receiver_synthesis(&method, std::slice::from_ref(&by_value), false)
            .unwrap()
            .unwrap();
        let call = generate_call(&method, Some(&receiver), None, false).unwrap();
        assert!(call.body.contains("(&recv).Feed(a0)"), "{}", call.body);

        // Only the `New…` convention counts, and only for the right type: an
        // arbitrary no-arg function returning it may touch the world.
        let mut opener = func("OpenDecoder", &[], false);
        opener.returns = Some("*Decoder".to_owned());
        let mut wrong_type = func("NewEncoder", &[], false);
        wrong_type.returns = Some("*Encoder".to_owned());
        for sibling in [opener, wrong_type] {
            assert!(
                receiver_synthesis(&method, std::slice::from_ref(&sibling), false).is_err(),
                "must not be treated as a constructor for Decoder"
            );
        }
    }

    #[test]
    fn stateful_argument_feeder_initializes_receiver_before_terminal_call() {
        let mut execute = func("Execute", &[], true);
        execute.receiver_type = Some("*Command".to_owned());
        let mut set_args = func("SetArgs", &[("args", "[]string")], true);
        set_args.receiver_type = Some("*Command".to_owned());
        let siblings = vec![set_args.clone(), execute.clone()];

        let receiver = receiver_synthesis(&execute, &siblings, false)
            .expect("public state feeder makes the receiver constructible")
            .expect("method receiver");
        assert!(receiver.forced.is_none());
        let call = generate_call(&execute, Some(&receiver), Some(&set_args), false).unwrap();
        assert!(call.body.contains("var recv tgt.Command"), "{}", call.body);
        assert!(
            call.body.contains("stateInput := bhfArgs(c.rest())"),
            "{}",
            call.body
        );
        assert!(
            call.body.contains("(&recv).SetArgs(stateInput)"),
            "{}",
            call.body
        );
        assert!(call
            .body
            .contains("bhfMarkTargetEntry()\n\t(&recv).Execute()"));
        assert!(call.forced_detail.is_none());
    }

    #[test]
    fn forced_receiver_refuses_what_the_harness_cannot_name() {
        for receiver_type in ["*decoder", "Tree[T]", "other.Decoder", ""] {
            let mut method = func("Feed", &[("data", "[]byte")], true);
            method.receiver_type = Some(receiver_type.to_owned());
            assert!(
                receiver_synthesis(&method, &[], true).is_err(),
                "`{receiver_type}` is not nameable from the harness package"
            );
        }
    }

    #[test]
    fn harness_visible_type_qualifies_only_what_it_can_reach() {
        assert_eq!(
            harness_visible_go_type("[]Record").as_deref(),
            Some("[]tgt.Record")
        );
        assert_eq!(
            harness_visible_go_type("map[string]int").as_deref(),
            Some("map[string]int")
        );
        assert_eq!(
            harness_visible_go_type("*Node").as_deref(),
            Some("*tgt.Node")
        );
        assert_eq!(
            harness_visible_go_type("io.Writer").as_deref(),
            Some("io.Writer")
        );
        assert_eq!(
            harness_visible_go_type("chan int").as_deref(),
            Some("chan int")
        );
        for unreachable in [
            "config",          // unexported: inaccessible from any other package
            "[]config",        // ... including inside a composite
            "net.Conn",        // a package the harness does not import
            "Tree[string]",    // generic instantiation
            "...string",       // variadic
            "struct{a int}",   // inline literal: `a` is a field, not a type
            "func(r int) int", // inline literal: `r` is a parameter, not a type
            "interface{ Read() }",
        ] {
            assert_eq!(harness_visible_go_type(unreachable), None, "{unreachable}");
        }
    }

    #[test]
    fn import_path_computation() {
        let root = Path::new("/proj");
        let f = Path::new("/proj/internal/parser/p.go");
        assert_eq!(
            compute_import_path("github.com/x/proj", root, f),
            "github.com/x/proj/internal/parser"
        );
        let rootf = Path::new("/proj/p.go");
        assert_eq!(
            compute_import_path("github.com/x/proj", root, rootf),
            "github.com/x/proj"
        );
    }

    #[test]
    fn coverage_falls_back_from_module_graph_to_exact_target_package() {
        assert_eq!(
            coverage_package_patterns(
                "github.com/example/project",
                "github.com/example/project/internal/parser"
            ),
            vec![
                "github.com/example/project/...,github.com/example/project/bhfharness".to_owned(),
                "github.com/example/project/internal/parser,github.com/example/project/bhfharness"
                    .to_owned(),
            ]
        );
        assert_eq!(
            coverage_package_patterns("github.com/example/project", "github.com/example/project"),
            vec![
                "github.com/example/project/...,github.com/example/project/bhfharness".to_owned(),
                "github.com/example/project,github.com/example/project/bhfharness".to_owned(),
            ]
        );
    }

    #[test]
    fn parse_go_minor_extracts_major_minor() {
        assert_eq!(parse_go_minor("go1.22.2").as_deref(), Some("1.22"));
        assert_eq!(parse_go_minor("go1.24\n").as_deref(), Some("1.24"));
        assert_eq!(parse_go_minor("  go1.21  ").as_deref(), Some("1.21"));
        // Toolchains with a pre-release minor keep the numeric prefix.
        assert_eq!(parse_go_minor("go1.25rc1").as_deref(), Some("1.25"));
        assert_eq!(parse_go_minor("devel go1.99"), None);
        assert_eq!(parse_go_minor(""), None);
    }

    #[test]
    fn lower_go_mod_directive_lowers_go_and_drops_toolchain() {
        // A module declaring a too-new directive (+ a toolchain pin) is rewritten
        // to the local version so the build isn't gated; everything else is kept.
        let src = "module github.com/x/y\n\ngo 1.24\n\ntoolchain go1.24.0\n\nrequire github.com/z/w v1.2.3\n";
        let out = lower_go_mod_directive(src, "1.22");
        assert!(out.contains("go 1.22\n"), "go directive lowered: {out}");
        assert!(
            !out.contains("1.24"),
            "no 1.24 directive/toolchain remains: {out}"
        );
        assert!(!out.contains("toolchain "), "toolchain pin dropped: {out}");
        assert!(out.contains("module github.com/x/y"), "module line kept");
        assert!(
            out.contains("require github.com/z/w v1.2.3"),
            "require kept"
        );
    }

    #[test]
    fn lower_go_mod_directive_leaves_non_version_go_lines() {
        // `go` appearing as a require path segment or comment must not be touched;
        // only a `go <digit>` directive is rewritten.
        let src = "module m\ngo 1.23\nrequire golang.org/x/text v0.3.0\n";
        let out = lower_go_mod_directive(src, "1.22");
        assert!(out.contains("go 1.22\n"));
        assert!(out.contains("require golang.org/x/text v0.3.0"));
    }

    /// #399: the generated harness asks whether a recovered panic is a
    /// `Must` function's contract before it reports a finding, and says
    /// whether the target is a `Must` function.
    #[test]
    fn the_harness_checks_for_a_must_contract_before_reporting_a_panic() {
        let main_go = generate_main_go("x/y", "\ttgt.F()\n", false);
        let recover = main_go.find("if r := recover(); r != nil {").unwrap();
        let contract = main_go.find("if bhfContractPanic(r) {").unwrap();
        let finding = main_go.find("== bhf go finding: ").unwrap();
        assert!(recover < contract && contract < finding, "{main_go}");
        assert!(main_go.contains("func bhfContractPanic(r interface{}) bool {"));
        assert!(
            main_go.contains("\t\"runtime\"\n"),
            "imports runtime: {main_go}"
        );
        assert!(main_go.contains("\nconst bhfMustTarget = false\n"));
        let must = generate_main_go("x/y", "\ttgt.MustF()\n", true);
        assert!(must.contains("\nconst bhfMustTarget = true\n"), "{must}");
    }

    /// #399: run the harness runtime's `Must` test in Go on the panics it must
    /// tell apart. When the target is a `Must` function, a `Must` function's
    /// own `panic`, through `log.Panicf`, of a method, of a generic function
    /// and of `regexp.MustCompile` is its contract. When it is not, only
    /// `template.Must`'s is: a target that passes its input to a `Must`
    /// function breaks that function's contract. A runtime fault in a `Must`
    /// body, a panic in code a `Must` function calls, and an ordinary
    /// function's panic never are.
    #[test]
    fn the_must_contract_test_tells_a_documented_panic_from_a_fault() {
        let Some(go) = probe_go() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module example.test/must\n\ngo 1.21\n",
        )
        .unwrap();
        let program = format!(
            r#"package main

import (
	"errors"
	"fmt"
	"log"
	"regexp"
	"runtime"
	"strings"
	"text/template"
)

{GO_CONTRACT_PANIC_RUNTIME}
var bhfMustTarget bool

type Widget struct{{}}

func ParseWidget(s string) (int, error) {{
	if s == "" {{
		return 0, errors.New("empty widget")
	}}
	return len(s), nil
}}

func MustParseWidget(s string) int {{
	n, err := ParseWidget(s)
	if err != nil {{
		panic(err)
	}}
	return n
}}

func MustLogged(s string) {{ log.Panicf("bad widget %q", s) }}

func (Widget) MustCopyAt(s string) {{ panic("widget: bad offset") }}

func MustOf[V any](v V, err error) V {{
	if err != nil {{
		panic(err)
	}}
	return v
}}

func MustIndex(s string) byte {{ return s[5] }}

func decodeDeep(s string) {{ panic("unreachable state") }}

func MustDecode(s string) {{ decodeDeep(s) }}

func ParseRecord(s string) {{ panic("record: truncated") }}

func classify(name string, call func()) {{
	defer func() {{
		fmt.Printf("%s %s=%v\n", map[bool]string{{true: "must", false: "plain"}}[bhfMustTarget],
			name, bhfContractPanic(recover()))
	}}()
	call()
}}

func main() {{
	_ = runtime.Version
	_ = strings.Cut
	for _, must := range []bool{{true, false}} {{
		bhfMustTarget = must
		classify("must", func() {{ MustParseWidget("") }})
		classify("logged", func() {{ MustLogged("") }})
		classify("method", func() {{ Widget{{}}.MustCopyAt("") }})
		classify("generic", func() {{ MustOf(ParseWidget("")) }})
		classify("regexp", func() {{ regexp.MustCompile("(") }})
		classify("template", func() {{ template.Must(template.New("p").Delims("<", ">").Parse("<")) }})
		classify("fault", func() {{ MustIndex("a") }})
		classify("deeper", func() {{ MustDecode("") }})
		classify("plain", func() {{ ParseRecord("") }})
	}}
}}
"#
        );
        std::fs::write(dir.path().join("main.go"), program).unwrap();
        let mut run = Command::new(go);
        run.args(["run", "."])
            .current_dir(dir.path())
            .env("GOTOOLCHAIN", "local")
            .env("GOFLAGS", "-mod=mod");
        let out = crate::command_output::output_with_timeout(
            &mut run,
            std::time::Duration::from_secs(600),
        )
        .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let verdicts: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            verdicts,
            [
                "must must=true",
                "must logged=true",
                "must method=true",
                "must generic=true",
                "must regexp=true",
                "must template=true",
                "must fault=false",
                "must deeper=false",
                "must plain=false",
                "plain must=false",
                "plain logged=false",
                "plain method=false",
                "plain generic=false",
                "plain regexp=false",
                "plain template=true",
                "plain fault=false",
                "plain deeper=false",
                "plain plain=false",
            ],
            "{stdout}"
        );
    }

    /// #398: the load gate's harness stops after every package's `init` and
    /// before it touches the control pipe or reads an input, in the generated
    /// harness and in a native fuzz test's.
    #[test]
    fn both_harness_mains_stop_after_init_when_asked_to_load_only() {
        let fuzz_test = generate_fuzz_test_main_go(
            "x/y",
            "x/y/bhftesting",
            "FuzzParse",
            Path::new("/src/y"),
            Path::new("/src/y/testdata/fuzz/FuzzParse"),
        );
        for main_go in [generate_main_go("x/y", "\ttgt.F()\n", false), fuzz_test] {
            let main = &main_go[main_go.find("func main() {").expect("a main")..];
            let gate = main
                .find(
                    "if os.Getenv(\"BHF_GO_LOAD_ONLY\") != \"\" {\n\t\t\
                     os.Stdout.WriteString(\"bhf edges: \" + fmt.Sprint(bhfEdgeCount()) + \"\\n\")\n\t\t\
                     return\n\t}",
                )
                .unwrap_or_else(|| panic!("no load-only return in main: {main}"));
            let control = main.find("bhfControlPipe()").expect("a control pipe");
            assert!(gate < control, "{main}");
            assert!(gate < main.find("os.Args").expect("argv"), "{main}");
        }
    }

    /// #398: a package `init` that panics names its package and its message;
    /// the frame shapes are those `go1.22` prints for an `init` function, a
    /// closure in one, and a package-level variable's initializer.
    #[test]
    fn a_failed_load_names_the_package_whose_init_panicked() {
        let init_func = "panic: qtls.ClientSessionState doesn't match\n\n\
            goroutine 1 [running]:\n\
            github.com/marten-seemann/qtls-go1-15.init.0()\n\
            \t/go/pkg/mod/github.com/marten-seemann/qtls-go1-15@v0.1.1/unsafe.go:20 +0x132\n";
        assert_eq!(
            init_frame_package(init_func).as_deref(),
            Some("github.com/marten-seemann/qtls-go1-15")
        );
        let reason = load_failure_reason(init_func, "exit status: 2");
        assert!(
            reason.contains("package `github.com/marten-seemann/qtls-go1-15` panicked in its init")
                && reason.contains("`qtls.ClientSessionState doesn't match`")
                && reason.contains("not a finding"),
            "{reason}"
        );
        let closure = "panic: codec: state doesn't match\n\ngoroutine 1 [running]:\n\
            example.test/exp/codec.init.0.func1(...)\n\t/src/codec/codec.go:4\n\
            example.test/exp/codec.init.0()\n\t/src/codec/codec.go:4 +0x6a\n";
        assert_eq!(
            init_frame_package(closure).as_deref(),
            Some("example.test/exp/codec")
        );
        let initializer = "panic: bad table\n\ngoroutine 1 [running]:\n\
            gopkg.in/legacy.v3.Table.init(...)\n\t/src/legacy/table.go:12\n\
            gopkg.in/legacy.v3.build(...)\n\t/src/legacy/table.go:9\n\
            gopkg.in/legacy.v3.init()\n\t/src/legacy/table.go:5 +0x8c\n";
        assert_eq!(
            init_frame_package(initializer).as_deref(),
            Some("gopkg.in/legacy.v3")
        );
    }

    /// Only a package's `init` names a package: a method called `init`, a
    /// function whose name merely contains it, or a panic message does not.
    #[test]
    fn only_a_package_init_frame_names_a_package() {
        for stderr in [
            "panic: x\n\ngoroutine 1 [running]:\nexample.com/p.(*Codec).init(...)\n\t/p.go:3\n",
            "panic: x\n\ngoroutine 1 [running]:\nexample.com/p.initTable()\n\t/p.go:3 +0x1\n",
            "panic: x\n\ngoroutine 1 [running]:\nexample.com/p.(*Codec).init(...)\n\t/p.go:3\n\
             example.com/p.Load()\n\t/p.go:9 +0x1\n",
            "panic: a.init.0() failed\n",
            "created by example.com/p.init.0 in goroutine 1\n",
        ] {
            assert_eq!(init_frame_package(stderr), None, "{stderr}");
        }
        // A load that failed without a panic names what it printed last.
        let fatal = load_failure_reason(
            "2026/11/20 10:00:00 config: no profile directory\n",
            "exit status: 1",
        );
        assert!(
            fatal.contains("exited (exit status: 1) as its packages loaded")
                && fatal.contains("`2026/11/20 10:00:00 config: no profile directory`"),
            "{fatal}"
        );
    }

    #[test]
    fn main_go_carries_framed_marker() {
        let m = generate_main_go("x/y", "\ttgt.F()\n", false);
        assert!(
            m.contains("if os.Getenv(\"BHF_FRAMED\") != \"\" {\n\t\tbhfServe(control, runOne)\n")
        );
        assert!(m.contains("tgt \"x/y\""));
    }

    #[test]
    fn an_edge_count_is_read_from_what_a_harness_prints() {
        assert_eq!(
            edges_reported("codec: tables ready\nbhf edges: 812\n"),
            Some(812)
        );
        assert_eq!(edges_reported("bhf edges: 0\r\n"), Some(0));
        for unknown in ["", "bhf edges: -1\n", "edges: 3\n"] {
            assert_eq!(edges_reported(unknown), None, "{unknown:?}");
        }
    }

    fn have_go() -> bool {
        which::which("go").is_ok()
    }

    /// Build the harness of `Parse(data []byte)` of a module with `source` in
    /// `dir`, with `go`. Its binary.
    fn build_parse_harness(dir: &Path, go: &Path, source: &str) -> PathBuf {
        build_harness_of_parse(dir, go, source, "[]byte")
    }

    /// The same with another type for its parameter.
    fn build_harness_of_parse(dir: &Path, go: &Path, source: &str, takes: &str) -> PathBuf {
        let project = dir.join("project");
        let harness = dir.join("harness");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&harness).unwrap();
        if !project.join("go.mod").exists() {
            std::fs::write(project.join("go.mod"), "module example.com/m\n\ngo 1.18\n").unwrap();
        }
        std::fs::write(project.join("parse.go"), source).unwrap();
        write_harness_go_mod(&harness, &project, "example.com/m").unwrap();
        let call = plain(&func("Parse", &[("data", takes)], false)).unwrap();
        let main_go = generate_main_go("example.com/m", &call.body, false);
        for (name, text) in
            std::iter::once(("bhf_harness.go", main_go.as_str())).chain(GO_RUNTIME_FILES)
        {
            std::fs::write(harness.join(name), text).unwrap();
        }
        let bin = harness.join(format!("main{}", std::env::consts::EXE_SUFFIX));
        let scope = GoCoverageScope {
            module_path: "example.com/m",
            import_path: "example.com/m",
        };
        let build = resolve_and_build(go, &harness, &project, &bin, &scope).unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        bin
    }

    const PARSE: &str = "package m\n\nimport \"encoding/binary\"\n\n\
        func Parse(data []byte) int {\n\
        \tn := 0\n\
        \tfor _, b := range data {\n\
        \t\tif b == 'x' {\n\t\t\tn++\n\t\t}\n\
        \t}\n\
        \tif len(data) >= 8 && string(data[:4]) == \"MAGI\" {\n\
        \t\tif binary.LittleEndian.Uint32(data[4:]) == 0xfeedbeef {\n\t\t\tn += 1000\n\t\t}\n\
        \t}\n\
        \treturn n\n}\n";

    /// The engine's side of a harness: its pipes, and its maps, which are files.
    struct Served {
        child: std::process::Child,
        dir: PathBuf,
    }

    impl Served {
        const MAPS: [(&'static str, usize); 6] = [
            ("BHF_COV_SHM", 1 << 16),
            ("BHF_COV_CNT_SHM", 1 << 16),
            ("BHF_COV_SEEN_SHM", 4096 + (1 << 16) + (256 << 10)),
            ("BHF_COV_EXTENT_SHM", 8),
            ("BHF_CMP_SHM", 1 << 18),
            ("BHF_VP_SHM", 1 << 16),
        ];

        fn start(bin: &Path, dir: &Path) -> Self {
            for (name, size) in Self::MAPS {
                std::fs::write(dir.join(name), vec![0u8; size]).unwrap();
            }
            Self::start_again(bin, dir)
        }

        /// Start with the maps as another process of the harness left them.
        fn start_again(bin: &Path, dir: &Path) -> Self {
            let mut command = Command::new(bin);
            command
                .env("BHF_FRAMED", "1")
                .env("BHF_RUNTRACE_LOG", dir.join("events"))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            for (name, _) in Self::MAPS {
                command.env(name, dir.join(name));
            }
            let mut served = Self {
                child: command.spawn().unwrap(),
                dir: dir.to_owned(),
            };
            served.answer();
            served
        }

        fn answer(&mut self) {
            let mut answer = [0u8; 1];
            let pipe = self.child.stdout.as_mut().unwrap();
            pipe.read_exact(&mut answer).unwrap();
            assert_eq!(answer, [1]);
        }

        fn send(&mut self, frame: &[u8]) {
            use std::io::Write;
            let pipe = self.child.stdin.as_mut().unwrap();
            pipe.write_all(frame).unwrap();
            pipe.flush().unwrap();
        }

        fn run(&mut self, input: &[u8]) {
            self.send(&[&(input.len() as u32).to_le_bytes(), input].concat());
            self.answer();
        }

        fn map(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.dir.join(name)).unwrap()
        }

        fn write(&self, name: &str, at: u64, bytes: &[u8]) {
            use std::io::{Seek, SeekFrom, Write};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(self.dir.join(name))
                .unwrap();
            file.seek(SeekFrom::Start(at)).unwrap();
            file.write_all(bytes).unwrap();
        }

        fn word(&self, name: &str, word: usize) -> u32 {
            u32::from_ne_bytes(self.map(name)[4 * word..4 * word + 4].try_into().unwrap())
        }

        fn set_word(&self, name: &str, word: u64, value: u32) {
            self.write(name, 4 * word, &value.to_ne_bytes());
        }

        /// Clear the maps, as the engine does before an input it has to look at.
        fn clear(&self) {
            for name in ["BHF_COV_SHM", "BHF_COV_CNT_SHM"] {
                self.write(name, 0, &vec![0u8; 1 << 16]);
            }
            self.set_word("BHF_COV_SEEN_SHM", 0, 0);
        }

        /// Have it run `inputs`, made ahead. The index of the one it stopped at.
        fn run_ahead(&mut self, inputs: &[&[u8]]) -> u32 {
            self.clear();
            self.set_word("BHF_COV_SEEN_SHM", 4, 0);
            self.set_word("BHF_COV_SEEN_SHM", 5, inputs.len() as u32);
            self.set_word("BHF_COV_SEEN_SHM", 6, 10_000);
            let mut end = 0;
            for (index, input) in inputs.iter().enumerate() {
                self.write("BHF_COV_SEEN_SHM", 4096 + (1 << 16) + end, input);
                end += input.len() as u64;
                self.set_word("BHF_COV_SEEN_SHM", 8 + index as u64, end as u32);
            }
            self.send(&0xffff_fffeu32.to_le_bytes());
            self.answer();
            self.word("BHF_COV_SEEN_SHM", 4)
        }
    }

    impl Drop for Served {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The harness speaks what `c_runtime/bhf_driver.c` does: edges with their hit
    /// counts, a word for an input that shows nothing new, inputs made ahead, and
    /// the operands of comparisons when it is asked for them.
    #[test]
    fn a_harness_with_a_fuzzers_counters_speaks_the_drivers_protocol() {
        if cfg!(windows) || !have_go() {
            eprintln!("skip: needs go, and maps that are files");
            return;
        }
        const WRITTEN: u32 = 1;
        const NOTHING_NEW: u32 = 2;
        let dir = tempfile::tempdir().unwrap();
        let bin = build_parse_harness(dir.path(), &which::which("go").unwrap(), PARSE);
        assert_eq!(
            crate::coverage_kind::of_binary(&bin).map(|kind| kind.label()),
            Some("go-counters")
        );
        let mut served = Served::start(&bin, dir.path());
        let edges = served.word("BHF_COV_EXTENT_SHM", 0);
        assert_eq!(
            Some(u64::from(edges)),
            crate::coverage_kind::edge_count(&bin)
        );

        // Edges and hits: one more edge with an `x` in the input, and more hits of it
        // with more of them.
        let mut seen = |input: &[u8]| {
            served.clear();
            served.run(input);
            assert_eq!(served.word("BHF_COV_SEEN_SHM", 0), WRITTEN);
            (served.map("BHF_COV_SHM"), served.map("BHF_COV_CNT_SHM"))
        };
        let (plain_edges, _) = seen(b"abcdefghij");
        let (x_edges, x_hits) = seen(b"abxxxxxhij");
        let x: Vec<usize> = (0..x_edges.len())
            .filter(|&edge| x_edges[edge] != 0 && plain_edges[edge] == 0)
            .collect();
        assert_eq!(x.len(), 1);
        assert!(x[0] >= 1 && x[0] <= edges as usize, "numbered from one on");
        assert_eq!(x_hits[x[0]], 5);
        assert_eq!(seen(b"abxxxxxhij").1, x_hits, "each input starts at zero");

        // The engine has seen all of it, up to seven hits: nothing is written.
        let classes: Vec<u8> = x_hits
            .iter()
            .map(|&h| if h == 0 { 0 } else { 0x0f })
            .collect();
        let slow = seen(b"abcdefghijklmnopqrstuvwxyz").1; // a loop of 26
        let classes: Vec<u8> = classes
            .iter()
            .zip(&slow)
            .map(|(&class, &hits)| if hits == 0 { class } else { 0x3f })
            .collect();
        served.write("BHF_COV_SEEN_SHM", 4096, &classes);
        served.clear();
        served.run(b"abxxxxxhij");
        assert_eq!(served.word("BHF_COV_SEEN_SHM", 0), NOTHING_NEW);
        assert!(served.map("BHF_COV_SHM").iter().all(|&byte| byte == 0));

        // Three inputs made ahead: it stops at the second, which has a new edge.
        assert_eq!(served.run_ahead(&[b"abxxxxxhij", b"MAGI0000", b"abc"]), 1);
        assert_eq!(served.word("BHF_COV_SEEN_SHM", 0), WRITTEN);

        // Comparisons, only when asked for them.
        assert_eq!(served.word("BHF_CMP_SHM", 1), 0);
        served.set_word("BHF_CMP_SHM", 0, 1);
        let mut operands = Vec::new();
        for input in [b"ABCD1234", b"MAGI1234"] {
            served.run(input);
            let ring = served.map("BHF_CMP_SHM");
            let used = served.word("BHF_CMP_SHM", 1);
            assert_ne!(used & 0x8000_0000, 0);
            let used = (used & 0x7fff_ffff) as usize;
            let mut at = 8;
            while at < 8 + used {
                let (flags, a, b) = (ring[at + 4], ring[at + 5] as usize, ring[at + 6] as usize);
                let bytes = &ring[at + 8..at + 8 + a + b];
                operands.push((flags, bytes[..a].to_vec(), bytes[a..].to_vec()));
                at += (8 + a + b).next_multiple_of(4);
            }
        }
        let pair = |a: &[u8], b: &[u8]| {
            operands
                .iter()
                .any(|(_, x, y)| (x == a && y == b) || (x == b && y == a))
        };
        assert!(pair(b"ABCD", b"MAGI"), "{operands:?}");
        assert!(pair(b"1234", &0xfeed_beefu32.to_le_bytes()), "{operands:?}");
        // What it compares with is for the dictionary, too.
        let log = served.map("BHF_VP_SHM");
        assert!(memchr::memmem::find(&log, &0xfeed_beefu32.to_le_bytes()).is_some());

        // No more inputs.
        served.send(&u32::MAX.to_le_bytes());
        assert!(served.child.wait().unwrap().success());
    }

    /// A target can do to its process what it likes: take its standard input away,
    /// leave goroutines behind, and write to the log that the engine reads.
    #[test]
    fn what_a_target_leaves_behind_is_not_the_next_inputs() {
        if cfg!(windows) || !have_go() {
            eprintln!("skip: needs go, and maps that are files");
            return;
        }
        const SOURCE: &str = r#"package m

import (
	"encoding/binary"
	"os"
	"time"
)

var Rounds int

func Parse(args []string) int {
	if len(args[0]) >= 4 && binary.LittleEndian.Uint32([]byte(args[0])) == 0xfeedbeef {
		return 4
	}
	switch args[0] {
	case "two":
		if len(args) == 2 && args[1] == "words" {
			return 2
		}
	case "input":
		os.Stdin = nil
	case "later":
		go func() {
			for i := 0; i < 20; i++ {
				time.Sleep(time.Millisecond)
				Rounds++
			}
		}()
	case "log":
		log, err := os.OpenFile(os.Getenv("BHF_RUNTRACE_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			panic(err)
		}
		_, _ = log.WriteString("an event\n")
		_ = log.Close()
	}
	return 0
}
"#;
        let dir = tempfile::tempdir().unwrap();
        let go = which::which("go").unwrap();
        let bin = build_harness_of_parse(dir.path(), &go, SOURCE, "[]string");
        let mut served = Served::start(&bin, dir.path());
        let mut hits = |input: &[u8]| {
            served.clear();
            served.run(input);
            served.map("BHF_COV_CNT_SHM")
        };
        // Arguments end at a zero byte, and not at the four characters for one.
        assert_ne!(hits(b"two\0words"), hits(b"two\0sword"));
        assert_eq!(hits(b"two\\x00words"), hits(b"two\\x00sword"));
        let plain = hits(b"none");
        hits(b"input");
        assert_eq!(hits(b"none"), plain);
        hits(b"later");
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(hits(b"none"), plain);

        // With all counts seen, only the log can say that there is something to see.
        assert_eq!(served.word("BHF_COV_SEEN_SHM", 7), 1, "it looks at the log");
        served.write("BHF_COV_SEEN_SHM", 4096, &[0xff; 1 << 16]);
        assert_eq!(served.run_ahead(&[b"none", b"two", b"none"]), 2);
        assert_eq!(served.run_ahead(&[b"none", b"log", b"none"]), 1);

        // The dictionary's log is one for all processes, with each token once.
        served.set_word("BHF_CMP_SHM", 0, 1);
        served.run(b"four");
        let log = served.map("BHF_VP_SHM");
        assert!(memchr::memmem::find(&log, &0xfeed_beefu32.to_le_bytes()).is_some());
        drop(served);
        let mut served = Served::start_again(&bin, dir.path());
        served.run(b"four");
        assert_eq!(served.map("BHF_VP_SHM"), log);
    }

    /// The target's module and those it uses have counters, of the standard library
    /// what takes a document apart, and the harness has none.
    #[test]
    fn what_takes_a_document_apart_has_counters() {
        let scope = GoCoverageScope {
            module_path: "example.com/m",
            import_path: "example.com/m/codec",
        };
        let builds = scope.builds(Some(22));
        let first = builds[0].args.join(" ");
        assert!(
            first.starts_with(
                "-tags=bhf_counters -gcflags=all=-d=libfuzzer -gcflags=std= \
                 -gcflags=archive/...=-d=libfuzzer "
            ) && first.contains(" -gcflags=encoding/...=-d=libfuzzer ")
                && first.ends_with(
                    " -gcflags=example.com/m/bhfharness=-l \
                     -gcflags=example.com/m/bhfharness/bhftesting="
                ),
            "{first}"
        );
        assert_eq!(
            builds[1].args.join(" "),
            "-tags=bhf_counters -gcflags=example.com/m/...=-d=libfuzzer \
             -gcflags=example.com/m/bhfharness=-l -gcflags=example.com/m/bhfharness/bhftesting="
        );
        assert!(builds[0].most_edges < builds[1].most_edges);
        let covers: Vec<_> = builds[2..]
            .iter()
            .map(|build| build.args.join(" "))
            .collect();
        assert_eq!(
            covers,
            [
                "-tags=bhf_blocks -cover -covermode=atomic \
                 -coverpkg=example.com/m/...,example.com/m/bhfharness",
                "-tags=bhf_blocks -cover -covermode=atomic \
                 -coverpkg=example.com/m/codec,example.com/m/bhfharness",
                "",
            ]
        );
        // From Go 1.23 on, and for one that does not say, the linker is told.
        for minor in [Some(23), None] {
            for build in scope.builds(minor) {
                assert_eq!(build.args.last().unwrap(), "-ldflags=-checklinkname=0");
            }
        }
    }

    /// The compiler would put a function this short into the harness, which has no
    /// counters.
    #[test]
    fn a_target_of_one_line_has_its_edge() {
        if cfg!(windows) || !have_go() {
            eprintln!("skip: needs go, and maps that are files");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let source = "package m\n\nfunc Parse(data []byte) int { return len(data) }\n";
        let bin = build_parse_harness(dir.path(), &which::which("go").unwrap(), source);
        let mut served = Served::start(&bin, dir.path());
        served.run(b"a");
        let edges = served
            .map("BHF_COV_SHM")
            .iter()
            .filter(|&&b| b != 0)
            .count();
        assert_eq!(edges, 1);
    }

    /// Go takes the modules that a target needs from the main module, which is the
    /// harness: a target finds them as in its own build, whether its go.mod names a
    /// directory for one, a workspace has it, or its `vendor` directory does. The work
    /// directory can be in the workspace. The harness names no directory that it does
    /// not need, and it is written in the Go of a module that vendors for an old one.
    #[cfg(unix)]
    #[test]
    fn a_target_has_the_modules_of_its_own_build() {
        use std::os::unix::fs::PermissionsExt;
        if !have_go() {
            eprintln!("skip: needs go");
            return;
        }
        const USES: &str = "package m\n\nimport \"example.com/common/count\"\n\n\
            func Parse(data []byte) int { return count.Of(data) }\n";
        const COUNT: &str = "package count\n\nfunc Of(data []byte) int {\n\
            \tif len(data) > 3 {\n\t\treturn 1\n\t}\n\treturn 0\n}\n";
        const NEEDS: &str = "module example.com/m\n\ngo 1.18\n\nrequire example.com/common v1.2.3";
        let write = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        for from in ["replace", "workspace", "vendor"] {
            let dir = tempfile::tempdir().unwrap();
            let go = dir.path().join("offline").join("go");
            write(
                go.clone(),
                &format!(
                    "#!/bin/sh\nGOPROXY=off exec {} \"$@\"\n",
                    which::which("go").unwrap().display()
                ),
            );
            std::fs::set_permissions(&go, std::fs::Permissions::from_mode(0o755)).unwrap();
            let project = dir.path().join("project");
            let common = dir.path().join("a common one");
            if from == "vendor" {
                write(
                    project.join("go.mod"),
                    &format!("{}\n", NEEDS.replace("1.18", "1.16")),
                );
                write(
                    project.join("vendor/modules.txt"),
                    "# example.com/common v1.2.3\n## explicit\nexample.com/common/count\n",
                );
                write(
                    project.join("vendor/example.com/common/count/count.go"),
                    COUNT,
                );
            } else {
                write(
                    common.join("go.mod"),
                    "module example.com/common\n\ngo 1.18\n",
                );
                write(common.join("count/count.go"), COUNT);
            }
            if from == "replace" {
                write(
                    project.join("go.mod"),
                    &format!("{NEEDS}\n\nreplace (\n\texample.com/common => \"../a common one\" // near\n)\n"),
                );
            } else if from == "workspace" {
                write(project.join("go.mod"), &format!("{NEEDS}\n"));
                write(
                    dir.path().join("go.work"),
                    "go 1.18\n\nuse (\n\t./project\n\t\"./a common one\"\n\t./another\n)\n",
                );
                write(
                    dir.path().join("another/go.mod"),
                    "module example.com/another\n\ngo 1.18\n",
                );
            }
            let sums = project.join("go.sum");
            write(sums.clone(), "");
            std::fs::set_permissions(&sums, std::fs::Permissions::from_mode(0o444)).unwrap();
            let bin = build_parse_harness(dir.path(), &go, USES);
            let own = dir.path().join("harness");
            let go_mod = std::fs::read_to_string(own.join("go.mod")).unwrap();
            assert!(!go_mod.contains("example.com/another"), "{go_mod}");
            let sums = std::fs::metadata(own.join("go.sum")).unwrap();
            assert!(!sums.permissions().readonly(), "{from}");
            assert!(!project.join(GO_HARNESS_DIR).exists());
            let mut served = Served::start(&bin, dir.path());
            served.run(b"abcdef");
            let edges = served.map("BHF_COV_SHM");
            assert!(edges.iter().any(|&edge| edge != 0), "{from}");
        }
    }

    /// Only what is used is needed, but Go reads the go.mod of every module that one
    /// for an old Go requires, and of what those require.
    #[test]
    fn a_harness_names_the_directories_that_go_looks_into() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let dir = dir.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("go.mod"), text).unwrap();
        };
        let all = ["target", "used", "old", "older", "unused", "new"];
        let replace = |name: &&str| format!("\nreplace \"m/{name}\" => \"{name}\"\n");
        let fork = "\nreplace m/fork v1.0.0 => example.com/fork v1.0.1\n";
        write(
            "",
            &format!(
                "module h\n\ngo 1.21\n\nrequire m/target v0.0.0\n\n\
                 require (\n\tm/used v0.0.0 // indirect\n\tm/old v0.0.0 // indirect\n)\n{}{fork}",
                all.iter().map(replace).collect::<String>(),
            ),
        );
        write(
            "target",
            "module m/target\n\ngo 1.17\n\nrequire m/unused v0.0.0\n",
        );
        write("used", "module m/used\n\ngo 1.21.0\n");
        write("old", "module m/old\n\ngo 1.16\n\nrequire m/older v0.0.0\n");
        write("older", "module m/older\n\nrequire (\n\tm/new v0.0.0\n)\n");
        write(
            "new",
            "module m/new\n\ngo 1.20\n\nrequire m/unused v0.0.0\n",
        );
        drop_unneeded_directories(dir.path());
        let left = std::fs::read_to_string(dir.path().join("go.mod")).unwrap();
        for name in all {
            assert_eq!(
                left.contains(&replace(&name)),
                name != "unused",
                "{name}: {left}"
            );
        }
        assert!(left.starts_with("module h\n\ngo 1.21\n") && left.ends_with(fork));
    }

    /// The directives of the target's go.mod that a harness needs, however they are
    /// written. A directory is named from the root, and the target is where it is.
    #[test]
    fn the_replacements_of_a_module_are_those_of_its_harness() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("m");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(dir.path().join("one")).unwrap();
        std::fs::write(
            root.join("go.mod"),
            "module example.com/m // replace a => b\n\n\
             replace example.com/one => ../one\n\
             replace (\n\t\"example.com/two\" v1.0.0 => example.com/three v1.2.0 // a fork\n\
             \n\texample.com/m => ../elsewhere\n)\n\
             exclude example.com/four v1.0.0\n",
        )
        .unwrap();
        assert_eq!(
            other_modules(&root, "example.com/m"),
            format!(
                "\nreplace \"example.com/one\" => {}\n\
                 \nreplace \"example.com/two\" \"v1.0.0\" => \"example.com/three\" \"v1.2.0\"\n",
                serde_json::json!(crate::workdir::plain_canonical(&dir.path().join("one")))
            )
        );
        // A workspace that does not have the module says nothing of it.
        std::fs::write(
            dir.path().join("go.work"),
            "use ./other\nreplace a => ./b\n",
        )
        .unwrap();
        assert!(!other_modules(&root, "example.com/m").contains("\"a\""));
    }

    /// Without a module that it needs a target does not build however it is asked:
    /// one that waits for a silent network waits once.
    #[cfg(unix)]
    #[test]
    fn a_module_that_is_not_found_is_looked_for_once() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let go = dir.path().join("go");
        let asked = dir.path().join("asked");
        std::fs::write(
            &go,
            format!(
                "#!/bin/sh\ncase $1 in env) echo go1.22.2; exit;; esac\n\
                 echo \"$1\" >> {}\n\
                 echo 'go: example.com/a@v1.0.0: dial tcp 10.0.0.1:443: i/o timeout' >&2\nexit 1\n",
                asked.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&go, std::fs::Permissions::from_mode(0o755)).unwrap();
        let scope = GoCoverageScope {
            module_path: "example.com/m",
            import_path: "example.com/m",
        };
        let bin = dir.path().join("main");
        let build = resolve_and_build(&go, dir.path(), dir.path(), &bin, &scope).unwrap();
        assert!(is_unresolved(&build));
        assert_eq!(std::fs::read_to_string(&asked).unwrap(), "mod\nbuild\n");
    }

    /// A module that does not build with a fuzzer's counters has the blocks of
    /// `-cover`, and one that does not build so either has none, and is run.
    #[cfg(unix)]
    #[test]
    fn a_harness_has_the_best_coverage_that_builds() {
        use std::os::unix::fs::PermissionsExt;
        if !have_go() {
            eprintln!("skip: needs go");
            return;
        }
        for (refused, label) in [
            ("libfuzzer", Some("go-cover")),
            ("libfuzzer* | *cover", None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let go = dir.path().join("go");
            std::fs::write(
                &go,
                format!(
                    "#!/bin/sh\ncase \"$*\" in *{refused}*) echo refused >&2; exit 1;; esac\n\
                     exec {} \"$@\"\n",
                    which::which("go").unwrap().display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&go, std::fs::Permissions::from_mode(0o755)).unwrap();
            let bin = build_parse_harness(dir.path(), &go, PARSE);
            assert_eq!(
                crate::coverage_kind::of_binary(&bin).map(|kind| kind.label()),
                label
            );
            let mut served = Served::start(&bin, dir.path());
            served.run(b"abxxxxxhij");
            let edges = served
                .map("BHF_COV_SHM")
                .iter()
                .filter(|&&b| b != 0)
                .count();
            assert_eq!(edges > 0, refused == "libfuzzer", "{refused}: {edges}");
            // It takes no inputs made ahead, and says nothing of them.
            served.send(&0xffff_fffeu32.to_le_bytes());
            served.answer();
            served.run(b"abc");
        }
    }

    /// `context.Context` is call context, not fuzz input, and refusing it made
    /// the whole target undrivable — it was among the most common undrivable Go
    /// parameter types in the 500-project sweep. It must never be nil: a nil
    /// context panics the moment the callee touches Done()/Err(), and that panic
    /// would be bhf's fault rather than a finding.
    #[test]
    fn a_context_parameter_is_the_background_context_not_a_refusal() {
        assert_eq!(
            decode_for_type("context.Context", false).as_deref(),
            Some("c.ctx()")
        );
        assert_eq!(
            decode_for_type("context.Context", true).as_deref(),
            Some("c.ctx()")
        );
        // The helper it calls exists, returns the non-nil background context,
        // and keeps the import referenced so an unrelated harness still compiles.
        let main_go = generate_main_go("x/y", "\ttgt.F()\n", false);
        assert!(
            main_go.contains("func (c *cur) ctx() context.Context"),
            "{main_go}"
        );
        assert!(main_go.contains("context.Background()"), "{main_go}");
        assert!(
            main_go.contains("\"context\""),
            "the import must be present: {main_go}"
        );
    }

    /// Go decides "outside the internal tree" from the import path, so a harness
    /// module named `bhfharness` is outside every project and could never
    /// reach a target under an `internal/` — which is where a great deal of real
    /// Go code lives. Declaring it a child of the module under test satisfies the
    /// rule the same way the project's own packages do.
    #[test]
    fn the_harness_module_is_a_child_of_the_module_under_test() {
        assert_eq!(
            harness_module_path("github.com/santifer/career-ops/dashboard"),
            "github.com/santifer/career-ops/dashboard/bhfharness"
        );
        // A major-version suffix is part of the path and stays put.
        assert_eq!(
            harness_module_path("github.com/caddyserver/caddy/v2"),
            "github.com/caddyserver/caddy/v2/bhfharness"
        );
        // A trailing slash or an empty module path must still yield a legal name.
        assert_eq!(
            harness_module_path("example.com/x/"),
            "example.com/x/bhfharness"
        );
        assert_eq!(harness_module_path(""), "bhfharness");
    }

    #[test]
    fn a_module_path_is_read_from_its_line_as_go_reads_it() {
        for (line, path) in [
            ("module example.com/m", "example.com/m"),
            ("module \"gopkg.in/yaml.v3\"", "gopkg.in/yaml.v3"),
            ("module\t`example.com/m`  ", "example.com/m"),
            (
                "module example.com/old // Deprecated: use new",
                "example.com/old",
            ),
        ] {
            let go_mod = format!("// a module\n{line}\n\ngo 1.21\n");
            assert_eq!(module_path_of(&go_mod).as_deref(), Some(path), "{line}");
        }
        for none in ["", "go 1.21\n", "module\n", "modules x\n"] {
            assert_eq!(module_path_of(none), None, "{none:?}");
        }
    }

    /// Semantic import versioning: a `/vN` module path may only be required at a
    /// version starting `vN`. The hardcoded `v0.0.0-incompatible` made the
    /// harness `go.mod` fail to PARSE, which failed every target in the project —
    /// 51 of them across 9 of the 500-project sweep's 40 Go repos.
    #[test]
    fn a_major_version_suffixed_module_is_required_at_that_major() {
        assert_eq!(
            placeholder_module_version("github.com/caddyserver/caddy/v2"),
            "v2.0.0"
        );
        assert_eq!(
            placeholder_module_version("go.etcd.io/etcd/server/v3"),
            "v3.0.0"
        );
        assert_eq!(placeholder_module_version("example.com/x/v10"), "v10.0.0");
        // gopkg.in has it after a dot, as `.v0` and `.v1`, too.
        for (path, version) in [
            ("gopkg.in/yaml.v3", "v3.0.0"),
            ("gopkg.in/go-playground/validator.v9", "v9.0.0"),
            ("gopkg.in/check.v1", "v0.0.0-incompatible"),
            ("gopkg.in/fatih/pool.v2-unstable", "v2.0.0"),
            ("example.com/yaml.v3", "v0.0.0-incompatible"),
        ] {
            assert_eq!(placeholder_module_version(path), version, "{path}");
        }
        // No suffix, `/v1`, and a path whose last segment merely STARTS with `v`
        // keep the v0 spelling — Go wants exactly that for an unsuffixed module,
        // and `v2beta`/`vendor` are not major-version suffixes.
        for path in [
            "github.com/mhsanaei/3x-ui",
            "example.com/x/v1",
            "example.com/x/v2beta",
            "example.com/x/vendor",
            "singleword",
        ] {
            assert_eq!(
                placeholder_module_version(path),
                "v0.0.0-incompatible",
                "{path}"
            );
        }
    }

    /// A copied `package main` is renamed, with its `main`, and keeps every
    /// line where it was: the `//line` directive maps line 1 of the copy's
    /// second line to line 1 of the original.
    #[test]
    fn a_copied_main_package_is_renamed_and_keeps_its_line_numbers() {
        let source = "// Command tool.\n\
                      /*\n\
                      package main is what this is\n\
                      */\n\
                      package main // the tool\n\
                      \n\
                      func Parse(s string) int { return len(s) }\n\
                      \n\
                      func main() {\n\
                      \tfunc main() {}\n\
                      }\n\
                      \n\
                      func mainly() {}\n";
        let copied = loose_go_source(Path::new("/src/tool/tool.go"), source, true);
        let (directive, body) = copied.split_once('\n').unwrap();
        assert_eq!(directive, "//line /src/tool/tool.go:1");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), source.lines().count());
        assert_eq!(lines[2], "package main is what this is");
        assert_eq!(lines[4], "package bhftarget // the tool");
        assert_eq!(lines[8], "func bhfProgramMain() {");
        assert_eq!(lines[9], "\tfunc main() {}");
        assert_eq!(lines[12], "func mainly() {}");

        // Any other package is copied as it is, under the directive.
        let library = "package parser\n\nfunc main() {}\n";
        assert_eq!(
            loose_go_source(Path::new("/src/p.go"), library, false),
            format!("//line /src/p.go:1\n{library}")
        );
        // `package mainframe` is not `package main`.
        assert_eq!(renamed_package_clause("package mainframe\n"), None);
    }

    #[test]
    fn a_package_dir_name_becomes_a_module_path_element() {
        for (dir, element) in [
            ("/r/zh-tw", "zh-tw"),
            ("/r/my tool", "my-tool"),
            ("/r/v1.2", "v1-2"),
            ("/r/日本", "pkg"),
        ] {
            assert_eq!(module_path_element(Path::new(dir)), element, "{dir}");
        }
    }

    /// A package outside every module is copied with a `go.mod` of its own;
    /// its tests are left behind and the scanned tree is not written to.
    #[test]
    fn a_loose_package_is_copied_into_a_module_of_its_own() {
        let root = tempfile::tempdir().unwrap();
        let package_dir = root.path().join("legacy tool");
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(
            package_dir.join("tool.go"),
            "package main\n\nfunc main() {}\n",
        )
        .unwrap();
        std::fs::write(package_dir.join("tool_test.go"), "package main\n").unwrap();
        std::fs::write(package_dir.join("words.txt"), "embedded\n").unwrap();
        let auto_dir = root.path().join("harness");
        std::fs::create_dir_all(&auto_dir).unwrap();

        let (mod_root, module_path) =
            loose_package_module(&package_dir.join("tool.go"), &auto_dir, "main").unwrap();
        assert_eq!(mod_root, auto_dir.join(LOOSE_PACKAGE_DIR));
        assert_eq!(module_path, "bhf.local/legacy-tool");
        assert_eq!(
            std::fs::read_to_string(mod_root.join("go.mod")).unwrap(),
            "module bhf.local/legacy-tool\n\ngo 1.21\n"
        );
        let copied = std::fs::read_to_string(mod_root.join("tool.go")).unwrap();
        assert!(copied.contains("package bhftarget\n"), "{copied}");
        assert!(copied.contains("func bhfProgramMain() {}"), "{copied}");
        assert!(mod_root.join("words.txt").is_file());
        assert!(!mod_root.join("tool_test.go").exists());
        let mut left: Vec<_> = std::fs::read_dir(&package_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["tool.go", "tool_test.go", "words.txt"]);
    }

    /// Two files that each declare `main` are two `go run` programs: the
    /// copy holds only the target's.
    #[test]
    fn a_dir_of_standalone_programs_copies_only_the_targets_file() {
        let root = tempfile::tempdir().unwrap();
        let scripts = root.path().join("scripts");
        std::fs::create_dir_all(&scripts).unwrap();
        for name in ["build.go", "build_new.go"] {
            std::fs::write(
                scripts.join(name),
                "package main\n\nfunc FixHeader(s string) string { return s }\n\nfunc main() {}\n",
            )
            .unwrap();
        }
        std::fs::write(scripts.join("notes.md"), "notes\n").unwrap();
        let auto_dir = root.path().join("harness");
        std::fs::create_dir_all(&auto_dir).unwrap();
        let (mod_root, _) =
            loose_package_module(&scripts.join("build_new.go"), &auto_dir, "main").unwrap();
        let mut copied: Vec<_> = std::fs::read_dir(&mod_root)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        copied.sort();
        assert_eq!(copied, ["build_new.go", "go.mod", "notes.md"]);
    }

    #[test]
    fn a_fuzz_tests_package_is_copied_with_what_it_imports_from_its_module() {
        let root = tempfile::tempdir().unwrap();
        let module = root.path().join("widget");
        let write = |relative: &str, text: &str| {
            let path = module.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("go.mod", "module example.com/widget\n\ngo 1.21\n");
        write("go.sum", "");
        write(
            "parser/parse.go",
            "package parser\n\nimport (\n\t\"embed\"\n\t\"example.com/widget/codec\"\n)\n\n\
             //go:embed tables\nvar tables embed.FS\n\nfunc parse(b []byte) int { return codec.Len(b) }\n",
        );
        write("parser/parse_test.go", "package parser\n");
        write("parser/tables/kinds.txt", "kinds\n");
        write("parser/testdata/fuzz/FuzzParse/seed", "go test fuzz v1\n");
        write("parser/asm_amd64.s", "// assembly\n");
        write(
            "codec/codec.go",
            "package codec\n\nfunc Len(b []byte) int { return len(b) }\n",
        );
        // Not imported by the fuzz test's package: not copied.
        write("unrelated/unrelated.go", "package unrelated\n");
        // Imported only by the fuzz test's file.
        write("helpers/helpers.go", "package helpers\n");
        let dest = root.path().join("copy");
        let work = root.path().join("work");
        stage_module_closure(
            &module,
            "example.com/widget",
            &module.join("parser"),
            &["example.com/widget/helpers".to_owned(), "os".to_owned()],
            false,
            &dest,
            &work,
        )
        .unwrap();
        let mut copied = Vec::new();
        let mut stack = vec![dest.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    copied.push(
                        path.strip_prefix(&dest)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/"),
                    );
                }
            }
        }
        copied.sort();
        assert_eq!(
            copied,
            [
                "codec/codec.go",
                "go.mod",
                "go.sum",
                "helpers/helpers.go",
                "parser/asm_amd64.s",
                "parser/parse.go",
                "parser/tables/kinds.txt",
            ]
        );
        // Each copied Go file names its original, line for line.
        let parse = std::fs::read_to_string(dest.join("parser/parse.go")).unwrap();
        assert!(parse.starts_with(&format!(
            "//line {}:1\npackage parser\n",
            module.join("parser").join("parse.go").display()
        )));
    }

    #[test]
    fn an_external_fuzz_tests_package_clause_is_renamed_line_for_line() {
        let copied = external_test_source(
            Path::new("/src/codec/codec_test.go"),
            "// Package codec_test is the external test.\npackage codec_test\n\nimport \"testing\"\n",
            "codec_test",
        );
        assert_eq!(
            copied,
            "//line /src/codec/codec_test.go:1\n// Package codec_test is the external test.\n\
             package bhffuzz\n\nimport \"testing\"\n"
        );
        assert_eq!(
            fuzz_test_copy_name(Path::new("/src/codec/codec_test.go")),
            "bhf_fuzztest_codec.go"
        );
    }

    #[test]
    fn embed_patterns_name_the_directories_to_copy() {
        let dirs = embed_dirs(
            "//go:embed tables/*.txt static\n//go:embed \"all:assets\" *.json .hidden testdata/x\n",
        );
        assert_eq!(dirs, ["tables", "static", "assets"]);
    }

    #[test]
    fn the_fuzz_test_main_runs_the_fuzz_test_through_the_testing_stand_in() {
        let main = generate_fuzz_test_main_go(
            "example.com/widget/parser",
            "example.com/widget/bhfharness/bhftesting",
            "FuzzParse",
            Path::new("/src/parser"),
            Path::new("/src/parser/testdata/fuzz/FuzzParse"),
        );
        assert!(main.contains("\ttesting \"example.com/widget/bhfharness/bhftesting\"\n"));
        assert!(main.contains("\ttgt \"example.com/widget/parser\"\n"));
        assert!(main.contains(
            "testing.BhfMain(\"FuzzParse\", tgt.FuzzParse, \"/src/parser\", \
             \"/src/parser/testdata/fuzz/FuzzParse\", os.Getenv(\"BHF_GO_FUZZ_SEEDS\"), loop)"
        ));
        // The same loop and target-entry runtime as every Go harness.
        assert!(main.contains("bhfServe(control, func(data []byte) { runOne(run, data) })"));
        assert!(main.contains(GO_TARGET_ENTRY_RUNTIME));
        assert!(main.contains("bhfMarkTargetEntry()\n\trun(data)"));
        // The stand-in is the package `testing`, and names its own entry point
        // apart from the real package's.
        assert!(GO_TESTING_SHIM.contains("\npackage testing\n"));
        assert!(GO_TESTING_SHIM.contains("func BhfMain("));
    }
}
