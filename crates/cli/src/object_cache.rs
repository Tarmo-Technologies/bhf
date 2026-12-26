// SPDX-License-Identifier: Apache-2.0

//! The objects a sweep has compiled, kept so that no build compiles them again.
//!
//! A harness Makefile compiles the target's source, and the sources that
//! repairs added, in the command that links the harness. The next target of
//! the same file compiles them all again with the same flags, and so does each
//! round of the repair loop, while only the harness itself has changed.
//!
//! `bhf auto` therefore runs `make` with a directory first on `PATH` where the
//! compilers' names are links to bhf. Called by such a name, bhf finds the
//! compiler in the rest of `PATH`, has each source of the command compiled into
//! an object of its own, or takes the object an equal compile left, and has the
//! objects linked. The Makefiles know nothing of it: a `make` by hand runs the
//! compiler itself, with the same command lines.
//!
//! The objects are in `<work>/object-cache`, which the end of the run removes.
//! A run that was cut off leaves them to the one that resumes it.

#[cfg(target_os = "linux")]
mod command;
#[cfg(target_os = "linux")]
mod launcher;
#[cfg(target_os = "linux")]
mod store;

use crate::auto::storage::is_real_directory;
use harness_gen::compiler_family::{family_from_name, CompilerFamily};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// The directory of the kept objects, under the work directory.
pub(crate) const DIR: &str = "object-cache";

/// Tells bhf, called by a compiler's name, where the objects are kept.
const DIR_ENV: &str = "BHF_OBJECT_CACHE";
/// The bytes they may take.
const MAX_BYTES_ENV: &str = "BHF_OBJECT_CACHE_MAX_BYTES";

/// The most that the kept objects of a work directory take.
const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// The bhf program that runs. Not set in a test, whose own executable cannot
/// stand in for a compiler.
static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// The cache of the sweep that runs.
static OPEN: Mutex<Option<Cache>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cache {
    dir: PathBuf,
    max_bytes: u64,
}

/// As long as it is there, harness builds use the kept objects.
pub(crate) struct OpenCache(());

impl Drop for OpenCache {
    fn drop(&mut self) {
        *OPEN.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

/// Note that this process is bhf itself.
pub(crate) fn set_program() {
    if let Ok(program) = std::env::current_exe() {
        let _ = PROGRAM.set(program);
    }
}

/// How many bytes the kept objects may take in a work directory with a ceiling
/// of `max_work_dir_bytes` (0: none).
pub(crate) fn max_bytes(max_work_dir_bytes: u64) -> u64 {
    match max_work_dir_bytes {
        0 => MAX_BYTES,
        ceiling => MAX_BYTES.min(ceiling / 8),
    }
}

/// Keep the objects of this process's harness builds in `work_dir`.
pub(crate) fn open(work_dir: &Path, max_work_dir_bytes: u64) -> OpenCache {
    if cfg!(target_os = "linux") && PROGRAM.get().is_some() {
        if let Ok(work_dir) = std::path::absolute(work_dir) {
            let dir = work_dir.join(DIR);
            // What a run that was cut off left behind: files of its builds, and
            // links to the bhf that it was.
            let _ = std::fs::remove_dir_all(dir.join("tmp"));
            let _ = std::fs::remove_dir_all(links_dir(&dir));
            *OPEN.lock().unwrap_or_else(|p| p.into_inner()) = Some(Cache {
                dir,
                max_bytes: max_bytes(max_work_dir_bytes),
            });
        }
    }
    OpenCache(())
}

/// Remove the kept objects of `work_dir`, which builds may be using: they go on
/// and compile again what they no longer find.
pub(crate) fn give_way(work_dir: &Path) {
    let cache = work_dir.join(DIR);
    let units = units_dir(&cache);
    if !is_real_directory(&cache) || !is_real_directory(&units) {
        return;
    }
    for unit in std::fs::read_dir(&units).into_iter().flatten().flatten() {
        let _ = std::fs::remove_file(unit.path());
    }
}

/// Remove the whole cache of `work_dir`, which no build may be using. False when
/// there is none.
pub(crate) fn remove(work_dir: &Path) -> std::io::Result<bool> {
    match std::fs::remove_dir_all(work_dir.join(DIR)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        removed => removed.map(|()| true),
    }
}

/// Have the harness build `make` find bhf under the names of the compilers it
/// runs, `cc` and `cxx` among them.
///
/// A compiler given by its path, or with arguments, runs as it is.
pub(crate) fn add_to(make: &mut Command, cc: &str, cxx: &str) {
    let open = OPEN.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let (Some(cache), Some(program)) = (open, PROGRAM.get()) else {
        return;
    };
    let names = ["clang", "clang++", cc, cxx];
    // Without its links, `make` finds the compilers themselves.
    let _ = install(&cache, program, &names, make);
}

fn install(
    cache: &Cache,
    program: &Path,
    names: &[&str],
    make: &mut Command,
) -> Result<(), Box<dyn std::error::Error>> {
    let links = links_dir(&cache.dir);
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path =
        std::env::join_paths(std::iter::once(links.clone()).chain(std::env::split_paths(&path)))?;
    std::fs::create_dir_all(&links)?;
    for name in names {
        if stands_in_for(name) && !links.join(name).exists() {
            link_program(program, &links.join(name))?;
        }
    }
    make.env("PATH", path)
        .env(DIR_ENV, &cache.dir)
        .env(MAX_BYTES_ENV, cache.max_bytes.to_string());
    Ok(())
}

fn links_dir(cache: &Path) -> PathBuf {
    cache.join("bin")
}

/// The objects and their records.
fn units_dir(cache: &Path) -> PathBuf {
    cache.join("units")
}

/// Whether bhf can do the work of the compiler `name`, a bare name.
fn stands_in_for(name: &str) -> bool {
    !name.contains(['/', '\\', ' ', '"'])
        && matches!(
            family_from_name(name),
            Some(CompilerFamily::Clang | CompilerFamily::Gcc)
        )
}

#[cfg(unix)]
fn link_program(program: &Path, link: &Path) -> std::io::Result<()> {
    match std::os::unix::fs::symlink(program, link) {
        // Another build of the sweep put it there first.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        linked => linked,
    }
}

#[cfg(not(unix))]
fn link_program(_program: &Path, _link: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Do the work of the compiler this process was started as, when `argv` begins
/// with one that a harness build finds here.
#[cfg(target_os = "linux")]
pub(crate) fn run_as_compiler(argv: &[OsString]) -> Option<i32> {
    let dir = PathBuf::from(std::env::var_os(DIR_ENV)?);
    let (program, args) = argv.split_first()?;
    let name = Path::new(program).file_name()?.to_str()?;
    stands_in_for(name).then(|| run(name, args, &dir))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn run_as_compiler(_argv: &[OsString]) -> Option<i32> {
    None
}

#[cfg(target_os = "linux")]
fn run(name: &str, args: &[OsString], dir: &Path) -> i32 {
    use std::os::unix::process::CommandExt;
    let max_bytes = std::env::var(MAX_BYTES_ENV)
        .ok()
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or(MAX_BYTES);
    let path = path_without(
        &std::env::var_os("PATH").unwrap_or_default(),
        &links_dir(dir),
    );
    // The compiler, and what it starts, finds the others where they are.
    std::env::set_var("PATH", &path);
    std::env::remove_var(DIR_ENV);
    std::env::remove_var(MAX_BYTES_ENV);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let Ok(compiler) = which::which_in(name, Some(&path), &cwd) else {
        eprintln!("{name}: command not found");
        return 127;
    };
    let code = command::CompileCommand::parse(args).and_then(|command| {
        launcher::Launcher::new(name, &compiler, &cwd, dir, max_bytes)
            .and_then(|launcher| launcher.run(&command))
            .ok()
    });
    code.unwrap_or_else(|| {
        let error = Command::new(&compiler).arg0(name).args(args).exec();
        eprintln!("{name}: {error}");
        126
    })
}

/// `path` without the directory `left_out`.
#[cfg(target_os = "linux")]
fn path_without(path: &std::ffi::OsStr, left_out: &Path) -> OsString {
    let dirs = std::env::split_paths(path).filter(|dir| dir != left_out);
    std::env::join_paths(dirs).unwrap_or_default()
}
