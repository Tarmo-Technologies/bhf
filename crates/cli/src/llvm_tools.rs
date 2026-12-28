// SPDX-License-Identifier: Apache-2.0

//! Where LLVM's tools are. A distribution installs them without a version
//! (`llvm-cov`), under their release's (`llvm-cov-21`), in the release's own
//! directory (`/usr/lib/llvm-21/bin`), or in several of these.
//!
//! Most read what any release wrote, and [`find`] gives the first there is. The
//! two that read a coverage profile do not: a raw profile's format changes
//! between releases, and `llvm-profdata` refuses each but its own, newer or
//! older. [`CoverageToolFinder`] gives those of the compiler that built the
//! program.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// The tool `base` on `PATH`: without a version, else of the newest release.
pub(crate) fn find(base: &str) -> Option<PathBuf> {
    find_in(base, &std::env::var_os("PATH").unwrap_or_default())
}

/// [`find`] in the directories of `path`.
pub(crate) fn find_in(base: &str, path: &OsStr) -> Option<PathBuf> {
    on_path(base, path).or_else(|| {
        let newest = releases(base, path).into_iter().next()?;
        on_path(&format!("{base}-{newest}"), path)
    })
}

/// The releases whose `base` is on `path` under its version, newest first.
fn releases(base: &str, path: &OsStr) -> Vec<u32> {
    let mut releases: Vec<u32> = std::env::split_paths(path)
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let version = name.strip_prefix(base)?.strip_prefix('-')?;
            let version = version.strip_suffix(std::env::consts::EXE_SUFFIX)?;
            version.parse().ok()
        })
        .collect();
    releases.sort_unstable_by(|a, b| b.cmp(a));
    releases.dedup();
    releases
}

/// The program `name` in the first directory of `path` that has it.
pub(crate) fn on_path(name: &str, path: &OsStr) -> Option<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(path)
        .map(|dir| dir.join(&file))
        .find(|candidate| candidate.is_file())
}

/// The tools that read the coverage profiles of the programs one compiler
/// builds, both of one release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoverageTools {
    pub(crate) profdata: PathBuf,
    pub(crate) cov: PathBuf,
    compiler: String,
    release: Option<u32>,
}

/// Finds the [`CoverageTools`] of each compiler, once.
pub(crate) struct CoverageToolFinder {
    path: OsString,
    found: Mutex<BTreeMap<String, Result<CoverageTools, String>>>,
}

impl CoverageToolFinder {
    pub(crate) fn new() -> Self {
        Self::in_path(std::env::var_os("PATH").unwrap_or_default())
    }

    pub(crate) fn in_path(path: OsString) -> Self {
        Self {
            path,
            found: Mutex::default(),
        }
    }

    /// The tools for `compiler` (`clang`, `ccache clang-21`), or why there are
    /// none.
    pub(crate) fn of(&self, compiler: &str) -> Result<CoverageTools, String> {
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        found
            .entry(compiler.to_owned())
            .or_insert_with(|| coverage_tools_in(compiler, &self.path))
            .clone()
    }
}

/// The tools beside `compiler`, else those of its release on `path`, else
/// others: the format did not change with each release, so they may do.
fn coverage_tools_in(compiler: &str, path: &OsStr) -> Result<CoverageTools, String> {
    let release = ask(compiler, "--version", path)
        .as_deref()
        .and_then(crate::auto::rtsan::clang_major);
    let both = |tool: &dyn Fn(&str) -> Option<PathBuf>| tool("llvm-profdata").zip(tool("llvm-cov"));
    let of_release = |release: u32| both(&|base: &str| on_path(&format!("{base}-{release}"), path));
    both(&|base| own_tool(compiler, base, path))
        .or_else(|| release.and_then(of_release))
        .or_else(|| both(&|base| on_path(base, path)))
        .or_else(|| {
            releases("llvm-profdata", path)
                .into_iter()
                .find_map(of_release)
        })
        .map(|(profdata, cov)| CoverageTools {
            profdata,
            cov,
            compiler: compiler.to_owned(),
            release,
        })
        .ok_or_else(|| {
            format!(
                "llvm-profdata and llvm-cov, which read the coverage of what {} builds, \
                 were not found: {}",
                described(compiler, release),
                remedy(release)
            )
        })
}

/// The `tool` that `compiler` finds for itself: beside it, else on `path`. A
/// clang prints the bare name when it finds none.
fn own_tool(compiler: &str, tool: &str, path: &OsStr) -> Option<PathBuf> {
    let answer = ask(compiler, &format!("-print-prog-name={tool}"), path)?;
    let answer = Path::new(answer.trim());
    if !answer.is_absolute() {
        return None;
    }
    // clang for Windows leaves `.exe` out.
    let mut with_suffix = answer.as_os_str().to_owned();
    with_suffix.push(std::env::consts::EXE_SUFFIX);
    [answer.to_path_buf(), with_suffix.into()]
        .into_iter()
        .find(|file| file.is_file())
}

/// What `compiler`, a command as make takes it, prints for `question`.
fn ask(compiler: &str, question: &str, path: &OsStr) -> Option<String> {
    let mut words = compiler.split_whitespace();
    let mut command = Command::new(words.next()?);
    command.args(words).arg(question).env("PATH", path);
    let output =
        crate::command_output::output_with_timeout(&mut command, Duration::from_secs(30)).ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn described(compiler: &str, release: Option<u32>) -> String {
    match release {
        Some(release) => format!("{compiler} (LLVM {release})"),
        None => compiler.to_owned(),
    }
}

fn remedy(release: Option<u32>) -> String {
    match release {
        Some(release) => format!("install llvm-{release} (Debian and Ubuntu) or llvm"),
        None => "install llvm".to_owned(),
    }
}

/// That `tool` failed, with the first line of the `stderr` it wrote.
pub(crate) fn failure(tool: &Path, stderr: &str) -> String {
    match first_line(stderr) {
        Some(said) => format!("{} failed: {said}", tool.display()),
        None => format!("{} failed", tool.display()),
    }
}

/// The first line of `stderr` with something in it. Without the profile that
/// it is about, which would make it another line for each target.
fn first_line(stderr: &str) -> Option<String> {
    const MAX_CHARS: usize = 240;
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let line = line.rsplit_once(".profraw: ").map_or(line, |(_, why)| why);
    Some(line.chars().take(MAX_CHARS).collect())
}

impl CoverageTools {
    /// Why no coverage was measured, when `llvm-profdata` refused the profiles
    /// and said `stderr`.
    pub(crate) fn refusal(&self, stderr: &str) -> String {
        let Some(said) = first_line(stderr).filter(|said| said.contains("version")) else {
            return failure(&self.profdata, stderr);
        };
        format!(
            "{} does not read the coverage of what {} builds ({said}): {}",
            self.profdata.display(),
            described(&self.compiler, self.release),
            remedy(self.release)
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A directory of made-up programs.
    struct Bin(tempfile::TempDir);

    impl Bin {
        fn new(tools: &[&str]) -> Self {
            let bin = Self(tempfile::tempdir().unwrap());
            for tool in tools {
                bin.script(tool, "");
            }
            bin
        }

        fn script(&self, name: &str, body: &str) -> PathBuf {
            let file = self.0.path().join(name);
            std::fs::write(&file, format!("#!/bin/sh\n{body}")).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
            file
        }

        /// A clang `name` of `release`, whose own tools are those in `own`: it
        /// answers `-print-prog-name` with a bare name for one it lacks.
        fn clang(&self, name: &str, release: u32, own: Option<&Path>) {
            let own = own.map_or("/nowhere".into(), |dir| dir.display().to_string());
            self.script(
                name,
                &format!(
                    "echo run >>\"$0.runs\"\n\
                     case \"$1\" in\n\
                     --version) echo 'Ubuntu clang version {release}.1.8 (6ubuntu1)' ;;\n\
                     -print-prog-name=*) tool=\"${{1#*=}}\"\n\
                     if [ -f \"{own}/$tool\" ]; then echo \"{own}/$tool\"; else echo \"$tool\"; fi ;;\n\
                     esac\n"
                ),
            );
        }

        fn path(&self) -> OsString {
            self.0.path().into()
        }

        /// The files of `compiler`'s tools as `(llvm-profdata, llvm-cov)`.
        fn tools_of(&self, compiler: &str) -> Result<(String, String), String> {
            let tools = CoverageToolFinder::in_path(self.path()).of(compiler)?;
            let name = |tool: &Path| {
                let below = tool.strip_prefix(self.0.path()).unwrap_or(tool);
                below.display().to_string()
            };
            Ok((name(&tools.profdata), name(&tools.cov)))
        }
    }

    fn pair(profdata: &str, cov: &str) -> Result<(String, String), String> {
        Ok((profdata.to_owned(), cov.to_owned()))
    }

    #[test]
    fn a_tool_is_found_without_a_version_or_else_of_the_newest_release() {
        let bin = Bin::new(&["llvm-nm-9", "llvm-nm-20", "llvm-nm-22", "llvm-nm-old"]);
        let find = || find_in("llvm-nm", &bin.path());
        assert_eq!(find(), Some(bin.0.path().join("llvm-nm-22")));
        let plain = bin.script("llvm-nm", "");
        assert_eq!(find(), Some(plain));
        assert_eq!(find_in("llvm-cov", &bin.path()), None);
    }

    #[test]
    fn a_compilers_own_tools_come_before_any_on_path() {
        let own = Bin::new(&["llvm-cov", "llvm-profdata"]);
        let bin = Bin::new(&[
            "llvm-cov",
            "llvm-profdata",
            "llvm-cov-18",
            "llvm-profdata-18",
        ]);
        bin.clang("clang", 21, Some(own.0.path()));
        let file = |tool: &str| own.0.path().join(tool).display().to_string();
        let expected = pair(&file("llvm-profdata"), &file("llvm-cov"));
        assert_eq!(bin.tools_of("clang"), expected);
        // Behind a launcher, too.
        bin.script(
            "ccache",
            &format!("PATH={}\nexec \"$@\"\n", bin.0.path().display()),
        );
        assert_eq!(bin.tools_of("ccache clang"), expected);
    }

    #[test]
    fn without_its_own_a_compiler_gets_the_tools_of_its_release() {
        let bin = Bin::new(&[
            "llvm-cov-18",
            "llvm-profdata-18",
            "llvm-cov-21",
            "llvm-profdata-21",
            "llvm-cov-22",
            "llvm-profdata-22",
        ]);
        bin.clang("clang", 21, None);
        assert_eq!(
            bin.tools_of("clang"),
            pair("llvm-profdata-21", "llvm-cov-21")
        );
        // No release is known: the newest.
        assert_eq!(bin.tools_of("cc"), pair("llvm-profdata-22", "llvm-cov-22"));
    }

    /// `llvm-cov` of one release may not read what `llvm-profdata` of another
    /// one merged.
    #[test]
    fn both_tools_are_of_one_release() {
        let bin = Bin::new(&[
            "llvm-profdata-21",
            "llvm-cov-20",
            "llvm-profdata-20",
            "llvm-cov",
        ]);
        bin.clang("clang", 21, None);
        assert_eq!(
            bin.tools_of("clang"),
            pair("llvm-profdata-20", "llvm-cov-20")
        );
    }

    #[test]
    fn missing_tools_are_named_with_the_package_that_has_them() {
        let bin = Bin::new(&["llvm-profdata-21"]);
        bin.clang("clang", 21, None);
        assert_eq!(
            bin.tools_of("clang").unwrap_err(),
            "llvm-profdata and llvm-cov, which read the coverage of what clang (LLVM 21) builds, \
             were not found: install llvm-21 (Debian and Ubuntu) or llvm"
        );
        assert_eq!(
            bin.tools_of("cc").unwrap_err(),
            "llvm-profdata and llvm-cov, which read the coverage of what cc builds, \
             were not found: install llvm"
        );
    }

    #[test]
    fn a_compiler_is_asked_once_for_all_targets() {
        let bin = Bin::new(&["llvm-cov-21", "llvm-profdata-21"]);
        bin.clang("clang", 21, None);
        let finder = CoverageToolFinder::in_path(bin.path());
        let first = finder.of("clang");
        let runs = || std::fs::read_to_string(bin.0.path().join("clang.runs")).unwrap();
        let asked = runs();
        assert_eq!(finder.of("clang"), first);
        assert_eq!(runs(), asked);
    }

    #[test]
    fn a_refused_profile_is_told_with_what_to_install() {
        let bin = Bin::new(&["llvm-cov-18", "llvm-profdata-18"]);
        bin.clang("clang", 21, None);
        let tools = CoverageToolFinder::in_path(bin.path()).of("clang").unwrap();
        let profdata = tools.profdata.display();
        // As llvm-profdata 18 says it.
        assert_eq!(
            tools.refusal(
                "warning: /w/harnesses/H-1/cov_profraw/cov-0.profraw: raw profile version \
                 mismatch: Profile uses raw profile format version = 10; expected version = 9\n\
                 PLEASE update this tool to version in the raw profile\n\
                 error: no profile can be merged\n"
            ),
            format!(
                "{profdata} does not read the coverage of what clang (LLVM 21) builds (raw \
                 profile version mismatch: Profile uses raw profile format version = 10; \
                 expected version = 9): install llvm-21 (Debian and Ubuntu) or llvm"
            )
        );
        assert_eq!(
            tools.refusal("error: /w/cov.profdata: No space left on device\n"),
            format!("{profdata} failed: error: /w/cov.profdata: No space left on device")
        );
        assert_eq!(tools.refusal(""), format!("{profdata} failed"));
    }
}
