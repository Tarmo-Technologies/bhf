// SPDX-License-Identifier: Apache-2.0

//! Native Perl fuzzing lane (M3.2): generate a bhf harness module, copy the
//! `perl_runtime` (driver + Devel::BhfCov), and emit a `harnesses/<id>/main`
//! launcher that runs the target under `perl -d:BhfCov` speaking the
//! `BHF_FRAMED` fork-server protocol with DB::DB edge coverage into the shared
//! map — the SAME builtin-engine execution path as the other lanes, no third-party
//! fuzzer.
//!
//! Interpreted, like Python: there is no native binary. "Build" is a `perl -c`
//! syntax gate plus a `require` smoke-test (so an un-loadable target is a clean
//! skip, not a silent zero-exec run). The repair loop is a pass-through.

use crate::auto::candidate::Candidate;
use perl_parser::{parse_perl_subs, PerlSub};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub enum PerlBuildResult {
    Built,
    Failed { reason: String, skip: bool },
}

fn probe_perl() -> Option<PathBuf> {
    which::which("perl").ok()
}

/// M22: detected `(major, minor)` of a Perl interpreter from `$]` (e.g.
/// `5.036000` -> `(5, 36)`), or `None` if it could not be run/parsed. The driver
/// is written to run on Perl 5.6+; older interpreters skip with a clear reason.
fn perl_version(perl: &Path) -> Option<(u32, u32)> {
    let out = std::process::Command::new(perl)
        .arg("-e")
        .arg("print $]")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: f64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    let major = v.trunc() as u32;
    // The fractional part encodes minor.patch as .MMMPPP (5.036000 -> minor 36).
    let minor = (v.fract() * 1000.0).round() as u32;
    Some((major, minor))
}

/// Locate the bundled `perl_runtime/` (driver + Devel/BhfCov.pm).
fn locate_perl_runtime() -> Option<PathBuf> {
    crate::runtime_assets::locate("perl_runtime", "bhf_driver.pl")
}

pub fn build_perl_harness(
    candidate: &Candidate,
    work_dir: &Path,
    harness_id: &str,
    _source_root: &Path,
) -> PerlBuildResult {
    let Some(perl) = probe_perl() else {
        return PerlBuildResult::Failed {
            reason: "no `perl` interpreter found; install Perl 5 to fuzz Perl \
                     (the lane skips cleanly, like a GNAT-less Ada skip)"
                .to_owned(),
            skip: true,
        };
    };
    // M22: the driver is written to run on Perl 5.6+ (no `//` defined-or). An
    // older interpreter (Perl 4 / 5.0-5.5) skips with an actionable reason; the
    // Perl 4 lane is M22 Phase 5.
    if let Some((major, minor)) = perl_version(&perl) {
        if (major, minor) < (5, 6) {
            return PerlBuildResult::Failed {
                reason: format!(
                    "interpreter at {} is Perl {major}.{minor}; the Perl fuzzing lane \
                     requires Perl 5.6+ (Perl 4 is M22 Phase 5)",
                    perl.display()
                ),
                skip: true,
            };
        }
    }
    let Some(runtime) = locate_perl_runtime() else {
        return PerlBuildResult::Failed {
            reason: "could not locate the bundled perl_runtime/ (driver + Devel::BhfCov)"
                .to_owned(),
            skip: false,
        };
    };

    let (sub, call) = match resolve_target(candidate) {
        Ok(r) => r,
        Err(reason) => return PerlBuildResult::Failed { reason, skip: true },
    };

    // Without Windows' verbatim `\\?\` prefix, which `require` cannot
    // open there (#325).
    let target_abs = crate::workdir::plain_canonical(&candidate.source_path);
    let (module_root, _) = resolve_module_root(&target_abs, &sub.package);

    let auto_dir = crate::auto::layout::harness_dir(work_dir, harness_id);
    let devel_dir = auto_dir.join("Devel");
    if let Err(e) = std::fs::create_dir_all(&devel_dir) {
        return PerlBuildResult::Failed {
            reason: format!("create {}: {e}", devel_dir.display()),
            skip: false,
        };
    }
    if let Err(e) = std::fs::copy(
        runtime.join("bhf_driver.pl"),
        auto_dir.join("bhf_driver.pl"),
    ) {
        return PerlBuildResult::Failed {
            reason: format!("copy driver: {e}"),
            skip: false,
        };
    }
    if let Err(e) = std::fs::copy(runtime.join("Devel/BhfCov.pm"), devel_dir.join("BhfCov.pm")) {
        return PerlBuildResult::Failed {
            reason: format!("copy coverage module: {e}"),
            skip: false,
        };
    }

    let harness_src = generate_harness(
        &target_abs,
        &call,
        &format!("{}::{}", sub.package, sub.name),
    );
    let harness_path = auto_dir.join("bhfgen.pm");
    if let Err(e) = std::fs::write(&harness_path, &harness_src) {
        return PerlBuildResult::Failed {
            reason: format!("write harness {}: {e}", harness_path.display()),
            skip: false,
        };
    }

    // Build gate 1: `perl -c` the harness (syntax only; the `require` inside is a
    // runtime op, so this does not execute the target).
    let target_dir = target_abs.parent().unwrap_or(Path::new("")).to_path_buf();
    let perl5lib = crate::launch_spec::search_path(&[&auto_dir, &module_root, &target_dir]);
    let compile = crate::command_output::output_with_timeout(
        Command::new(&perl)
            .arg("-c")
            .arg(&harness_path)
            .current_dir(&auto_dir)
            .env("PERL5LIB", &perl5lib),
        Duration::from_secs(30),
    );
    match compile {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            return PerlBuildResult::Failed {
                reason: format!(
                    "perl -c of generated harness failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .last()
                        .unwrap_or("")
                ),
                skip: false,
            };
        }
        Err(e) => {
            return PerlBuildResult::Failed {
                reason: format!("could not run perl -c: {e}"),
                skip: false,
            };
        }
    }

    // Build gate 2: require smoke-test — actually load the harness (which requires
    // the target) so an un-loadable target (missing CPAN dep, compile error in the
    // module) is a CLEAN SKIP, not a silent zero-exec run.
    let smoke = crate::command_output::output_with_timeout(
        Command::new(&perl)
            .arg("-e")
            .arg(format!("require q{{{}}}; 1", harness_path.display()))
            .current_dir(&auto_dir)
            .env("PERL5LIB", &perl5lib),
        Duration::from_secs(30),
    );
    match smoke {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let reason = crate::auto::script_load_roots::unloadable_reason(
                &sub.package,
                &String::from_utf8_lossy(&out.stderr),
            );
            return PerlBuildResult::Failed { reason, skip: true };
        }
        Err(e) => {
            return PerlBuildResult::Failed {
                reason: format!("could not run require smoke-test: {e}"),
                skip: false,
            };
        }
    }

    // Emit the launcher. Carries the BHF_FRAMED marker the engine greps for.
    let main_path = auto_dir.join("main");
    let driver = auto_dir.join("bhf_driver.pl");
    let top_pkg = sub.package.split("::").next().unwrap_or(&sub.package);
    let script = format!(
        "#!/bin/sh\n\
         # BHF_FRAMED BHF_PL_LAUNCHER bhf Perl driver launcher (native Perl lane).\n\
         # The engine sets BHF_FRAMED + BHF_COV_SHM; perl inherits them. Run under\n\
         # `perl -d:BhfCov` so DB::DB records edge coverage into the shared map.\n\
         BHF_HARNESS=\"{harness}\" \\\n\
         BHF_TARGET_PACKAGE=\"{pkg}\" \\\n\
         BHF_TRACE_PREFIX=\"{trace}\" \\\n\
         BHF_COVERED_LINES=\"{covered}\" \\\n\
         PERL5LIB=\"{perl5lib}{separator}${{PERL5LIB}}\" \\\n\
         exec \"{perl}\" -d:BhfCov \"{driver}\" \"$@\"\n",
        harness = harness_path.display(),
        pkg = top_pkg,
        trace = module_root.display(),
        covered = auto_dir.join("covered-lines.txt").display(),
        perl5lib = perl5lib,
        separator = if cfg!(windows) { ';' } else { ':' },
        perl = perl.display(),
        driver = driver.display(),
    );
    if let Err(e) = std::fs::write(&main_path, script) {
        return PerlBuildResult::Failed {
            reason: format!("write launcher {}: {e}", main_path.display()),
            skip: false,
        };
    }
    if let Err(e) = make_executable(&main_path) {
        return PerlBuildResult::Failed {
            reason: format!("chmod +x {}: {e}", main_path.display()),
            skip: false,
        };
    }
    // Where `main` cannot run (native Windows, #325): perl on the driver with
    // the environment the script sets.
    let inherited = std::env::var("PERL5LIB").unwrap_or_default();
    let launch = replay_min::Launch {
        program: perl.clone(),
        args: vec!["-d:BhfCov".to_owned(), driver.display().to_string()],
        env: vec![
            ("BHF_HARNESS".to_owned(), harness_path.display().to_string()),
            ("BHF_TARGET_PACKAGE".to_owned(), top_pkg.to_owned()),
            (
                "BHF_TRACE_PREFIX".to_owned(),
                module_root.display().to_string(),
            ),
            (
                "BHF_COVERED_LINES".to_owned(),
                auto_dir.join("covered-lines.txt").display().to_string(),
            ),
            (
                "PERL5LIB".to_owned(),
                if inherited.is_empty() {
                    perl5lib.clone()
                } else {
                    crate::launch_spec::search_path(&[Path::new(&perl5lib), Path::new(&inherited)])
                },
            ),
        ],
    };
    if let Err(e) = crate::launch_spec::write(&main_path, &launch) {
        return PerlBuildResult::Failed {
            reason: format!("write launch spec in {}: {e}", auto_dir.display()),
            skip: false,
        };
    }
    PerlBuildResult::Built
}

/// Resolve the target sub + the Perl call expression. For an OO method, construct
/// the receiver via `Package->new` IFF the package defines a `new` sub; otherwise
/// skip cleanly (no-arg-ctor first cut, like the other lanes).
fn resolve_target(candidate: &Candidate) -> Result<(PerlSub, String), String> {
    let source = crate::source_text::read_source_text(&candidate.source_path)
        .map_err(|e| format!("read {}: {e}", candidate.source_path.display()))?;
    let subs = parse_perl_subs(&source).map_err(|_| "failed to parse Perl source".to_owned())?;
    let sub = subs
        .iter()
        .find(|s| s.qualified() == candidate.name && s.line == candidate.line)
        .or_else(|| subs.iter().find(|s| s.qualified() == candidate.name))
        .cloned()
        .ok_or_else(|| format!("target `{}` no longer present in source", candidate.name))?;

    let call = if sub.is_method {
        let has_new = subs
            .iter()
            .any(|s| s.package == sub.package && s.name == "new");
        if !has_new {
            return Err(format!(
                "OO method `{}` needs a receiver, but `{}` has no `new` constructor; \
                 only no-arg-constructible receivers are supported (skipped cleanly)",
                sub.qualified(),
                sub.package
            ));
        }
        format!("{}->new->{}($data)", sub.package, sub.name)
    } else {
        format!("{}::{}($data)", sub.package, sub.name)
    };
    Ok((sub, call))
}

/// Compute the `@INC` root for a Perl module so its own `use`/`require` resolve:
/// strip the `Package/Path.pm` components from the end of the file path, by
/// component so a Windows path's separators count too. Falls back to the file's
/// directory for a `package main` script or a path/package mismatch.
fn resolve_module_root(target_abs: &Path, package: &str) -> (PathBuf, ()) {
    let dir = target_abs
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if package == "main" || package.is_empty() {
        return (dir, ());
    }
    let parts: Vec<&str> = package.split("::").collect();
    let mut parts = parts.into_iter().rev();
    let file = parts.next().map(|last| format!("{last}.pm"));
    if target_abs.file_name().and_then(|name| name.to_str()) != file.as_deref() {
        return (dir, ());
    }
    let mut root = dir.clone();
    for part in parts {
        if root.file_name().and_then(|name| name.to_str()) != Some(part) || !root.pop() {
            return (dir, ());
        }
    }
    if root.as_os_str().is_empty() {
        return (dir, ());
    }
    (root, ())
}

/// Emit `bhfgen.pm` exposing `bhfgen::bhf_run_one($bytes)`.
fn generate_harness(target_abs: &Path, call: &str, sub_name: &str) -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         # Generated by bhf (native Perl lane). Loads the target and passes the\n\
         # fuzz bytes as a string scalar. Do not edit.\n\
         package bhfgen;\n\
         use strict;\n\
         use warnings;\n\
         # A standalone script (cloc, sqitch, any `#!perl` tool) RUNS its main body\n\
         # on require, prints usage for an empty @ARGV, and exits — which aborts the\n\
         # load even though perl has already compiled the file and defined every\n\
         # named sub. Neutralise the exit, silence the body's output, and judge the\n\
         # load by whether the target sub exists rather than by how the body ended.\n\
         BEGIN {{ *CORE::GLOBAL::exit = sub {{ die \"bhf_load_exit\\n\" }}; }}\n\
         {{\n\
         \x20   # `require FILE` compiles into the CALLER's package, so a script\n\
         \x20   # whose subs are implicitly `main::` would land in this harness's\n\
         \x20   # package and appear undefined. Load it as main.\n\
         \x20   package main;\n\
         \x20   local @ARGV = ();\n\
         \x20   open(my $bhf_devnull, '>', '/dev/null');\n\
         \x20   my $bhf_saved;\n\
         \x20   $bhf_saved = select($bhf_devnull) if $bhf_devnull;\n\
         \x20   eval {{ require q{{{target}}}; 1 }};\n\
         \x20   my $bhf_err = $@;\n\
         \x20   select($bhf_saved) if defined $bhf_saved;\n\
         \x20   unless (defined &{{'{sub_name}'}}) {{\n\
         \x20       die $bhf_err || \"bhf: `{sub_name}` undefined after load\\n\";\n\
         \x20   }}\n\
         }}\n\
         \n\
         my $bhf_target_entered = 0;\n\
         sub bhf_mark_target_entry {{\n\
         \x20   return if $bhf_target_entered;\n\
         \x20   my $path = $ENV{{BHF_TARGET_ENTRY_SHM}} or return;\n\
         \x20   if (open(my $entry, '>', $path)) {{\n\
         \x20       binmode($entry);\n\
         \x20       print {{$entry}} \"\\x01\";\n\
         \x20       close($entry);\n\
         \x20       $bhf_target_entered = 1;\n\
         \x20   }}\n\
         }}\n\
         \n\
         sub bhf_run_one {{\n\
         \x20   my ($data) = @_;\n\
         \x20   bhf_mark_target_entry();\n\
         \x20   {call};\n\
         }}\n\
         1;\n",
        target = target_abs.display(),
        call = call,
        sub_name = sub_name,
    )
}

#[cfg(unix)]
fn make_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_loads_target_and_calls_function() {
        let h = generate_harness(
            Path::new("/proj/lib/My/P.pm"),
            "My::P::parse($data)",
            "My::P::parse",
        );
        assert!(h.contains("require q{/proj/lib/My/P.pm}"));
        assert!(h.contains("My::P::parse($data)"));
        assert!(h.contains("sub bhf_run_one"));
        assert!(
            h.contains("bhf_mark_target_entry();\n    My::P::parse($data)"),
            "entry checkpoint must immediately precede the selected call: {h}"
        );
    }

    #[test]
    fn a_standalone_script_survives_its_own_exit_during_load() {
        // cloc is 20k lines of Perl in an extension-less file whose main body
        // prints usage and exits when @ARGV is empty. perl has already compiled
        // and defined every sub by then, so the load must be judged by whether
        // the target sub exists, not by how the body ended.
        let h = generate_harness(
            Path::new("/proj/cloc"),
            "main::parse_line($data)",
            "main::parse_line",
        );
        assert!(
            h.contains("*CORE::GLOBAL::exit"),
            "exit must be neutralised"
        );
        assert!(
            h.contains("local @ARGV = ()"),
            "a script must not see arguments"
        );
        assert!(
            h.contains("package main;"),
            "a script's subs are main::, so it must be required as main: {h}"
        );
        assert!(
            h.contains("defined &{'main::parse_line'}"),
            "the load verdict is whether the sub exists: {h}"
        );
    }

    #[test]
    fn module_root_strips_package_path() {
        let (root, _) = resolve_module_root(Path::new("/proj/lib/My/Parser.pm"), "My::Parser");
        assert_eq!(root, Path::new("/proj/lib"));
    }

    /// The package's path is matched by component, so a Windows path's
    /// separators count, no separator is left at the root's end (it would
    /// escape the quote that ends it in the launcher), and a directory that
    /// only ends like the package's is not taken for it.
    #[test]
    fn module_root_strips_the_package_path_by_component() {
        let (root, _) = resolve_module_root(Path::new("/proj/lib/RecordParser.pm"), "RecordParser");
        assert_eq!(root.as_os_str(), "/proj/lib");
        let (root, _) = resolve_module_root(Path::new("/proj/libMy/Parser.pm"), "My::Parser");
        assert_eq!(
            root,
            Path::new("/proj/libMy"),
            "a mismatch falls back to the dir"
        );
        let (root, _) = resolve_module_root(Path::new("/proj/lib/Other.pm"), "My::Parser");
        assert_eq!(root, Path::new("/proj/lib"));
        if cfg!(windows) {
            let (root, _) =
                resolve_module_root(Path::new(r"C:\proj\lib\My\Parser.pm"), "My::Parser");
            assert_eq!(root.as_os_str(), r"C:\proj\lib");
        }
    }

    #[test]
    fn module_root_falls_back_to_dir_for_main() {
        let (root, _) = resolve_module_root(Path::new("/proj/script.pl"), "main");
        assert_eq!(root, Path::new("/proj"));
    }

    #[test]
    fn bundled_driver_runs_on_perl_5_6_no_defined_or() {
        // M22 Phase 1b: the driver must run on Perl 5.6-5.9 (legacy gov/mil), so
        // it must not use the `//` defined-or operator (5.10+). A regex delimiter
        // (`s/.../...//`) never has whitespace around `//`, so requiring spaces
        // distinguishes the operator from a regex.
        let runtime = locate_perl_runtime().expect("perl_runtime locatable in-tree");
        let driver = std::fs::read_to_string(runtime.join("bhf_driver.pl")).unwrap();
        for (i, line) in driver.lines().enumerate() {
            let code = line.split('#').next().unwrap_or("");
            assert!(
                !code.contains(" // "),
                "`//` defined-or at line {} breaks Perl <5.10: {line}",
                i + 1
            );
        }
    }

    /// A hang's report starts in the function that loops, wherever the signal
    /// finds it. Perl runs the handler in an `eval` of its own: when the signal
    /// came in the target and not in the coverage hook, that was the first frame,
    /// so one loop gave a finding in `(eval)` or in its function by chance.
    #[cfg(unix)]
    #[test]
    fn a_hang_is_reported_in_the_function_that_loops() {
        let Some(perl) = probe_perl() else {
            return; // no interpreter installed -> skip
        };
        let runtime = locate_perl_runtime().expect("perl_runtime locatable in-tree");
        let dir = tempfile::tempdir().unwrap();
        let harness = dir.path().join("harness.pl");
        std::fs::write(
            &harness,
            "use lib do { require File::Basename; File::Basename::dirname(__FILE__) };\n\
             package bhfgen;\nrequire Spin;\nsub bhf_run_one { Spin::outer($_[0]) }\n1;\n",
        )
        .unwrap();
        // One statement each: the coverage hook runs once, before the loop.
        std::fs::write(
            dir.path().join("Spin.pm"),
            "package Spin;\n\
             sub turn {\n    1 while 1;\n}\n\
             sub guarded {\n    eval {\n        1 while 1;\n    };\n}\n\
             sub outer { $_[0] eq 'e' ? guarded() : turn() }\n1;\n",
        )
        .unwrap();
        let module = dir.path().join("Spin.pm").display().to_string();
        let start = |input: &str| {
            let testcase = dir.path().join(input);
            std::fs::write(&testcase, input).unwrap();
            Command::new(&perl)
                .arg("-d:BhfCov")
                .arg(runtime.join("bhf_driver.pl"))
                .arg(&testcase)
                .env("BHF_HARNESS", &harness)
                .env("PERL5LIB", &runtime)
                .env("BHF_HANG_REPORT_MS", "300")
                .env_remove("BHF_FRAMED")
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let assert_reported = |run: std::process::Child, frames: &[String]| {
            let run = run.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&run.stderr);
            let reported: Vec<&str> = stderr
                .lines()
                .filter_map(|line| line.strip_prefix("== bhf frame: "))
                .collect();
            let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
            assert!(reported.starts_with(&frames), "{frames:?}: {stderr}");
        };
        let looping = [format!("Spin::turn @ {module}:3")];
        assert_reported(start("t"), &looping);
        // An `eval` of the target's is one of its frames.
        assert_reported(
            start("e"),
            &[
                format!("(eval) @ {module}:7"),
                format!("Spin::guarded @ {module}:6"),
            ],
        );
        // The clock's next second begins while these start. It is no second
        // that they have run, and the report still comes after its time.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let ahead = std::time::Duration::from_nanos((1_000_000_000 - now.subsec_nanos()).into());
        std::thread::scope(|scope| {
            for before_ms in (0..32).step_by(4) {
                let start = &start;
                scope.spawn(move || {
                    let before = std::time::Duration::from_millis(before_ms);
                    std::thread::sleep(ahead.saturating_sub(before));
                    let started = std::time::Instant::now();
                    start("t").wait().unwrap();
                    let ran = started.elapsed();
                    assert!(ran.as_millis() >= 250, "{before_ms} ms before: {ran:?}");
                });
            }
        });
    }

    #[test]
    fn perl_version_parses_installed_interpreter() {
        let Some(perl) = probe_perl() else {
            return; // no interpreter installed -> skip
        };
        let v = perl_version(&perl).expect("perl_version should parse a real interpreter");
        assert_eq!(v.0, 5, "modern perl is 5.x: {v:?}");
    }
}
