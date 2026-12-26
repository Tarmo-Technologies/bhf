// SPDX-License-Identifier: Apache-2.0

//! The compiler's part of a command, done with the objects at hand.

use super::command::{Action, CompileCommand, LinkWord, Unit};
use super::store::Store;
use crate::command_output::max_stream_bytes;
use harness_gen::compiler_family::{family_from_name, CompilerFamily};
use replay_min::capture::{output_within, ChildOutput, Keep, Kept};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

pub(super) struct Launcher<'a> {
    /// The name the compiler was called by.
    name: &'a str,
    compiler: &'a Path,
    cwd: &'a Path,
    store: Store,
    scratch: tempfile::TempDir,
    /// What the compiles said, held back until none of them can fail in a way
    /// that hands the whole command to the compiler.
    said: Kept,
}

impl<'a> Launcher<'a> {
    /// `compiler`, called as `name` in `cwd`, with the objects kept in `dir`.
    pub(super) fn new(
        name: &'a str,
        compiler: &'a Path,
        cwd: &'a Path,
        dir: &Path,
        max_bytes: u64,
    ) -> io::Result<Self> {
        let store = Store::open(dir, max_bytes, compiler, cwd)?;
        let scratch = dir.join("tmp");
        fs::create_dir_all(&scratch)?;
        Ok(Self {
            name,
            compiler,
            cwd,
            store,
            scratch: tempfile::Builder::new().prefix("").tempdir_in(scratch)?,
            said: Kept::new(Keep::Ends(max_stream_bytes())),
        })
    }

    /// Do what `command` asks for, and return its exit code. An error is one
    /// of bhf's own: nothing has been made or said yet.
    pub(super) fn run(mut self, command: &CompileCommand) -> io::Result<i32> {
        if command.action == Action::Check {
            return self.check(command);
        }
        let mut objects = Vec::new();
        let mut failed = None;
        // Like the compiler, go on to the other sources after a failure, so
        // that all of their diagnostics are there at once.
        for (index, unit) in command.units.iter().enumerate() {
            let object = self.object_path(index, unit);
            let code = self.compile(command, unit, &object)?;
            failed = failed.or((code != 0).then_some(code));
            objects.push(object);
        }
        let output = self.cwd.join(command.output.as_deref().unwrap_or_default());
        if let Some(code) = failed {
            self.say()?;
            return Ok(code);
        }
        if command.action == Action::Object {
            let _ = fs::remove_file(&output);
            fs::copy(&objects[0], &output)?;
            self.say()?;
            return Ok(0);
        }
        self.link(command, &objects)
    }

    /// `-fsyntax-only`: a unit there is an object of has passed the check.
    fn check(&mut self, command: &CompileCommand) -> io::Result<i32> {
        let mut failed = None;
        for (index, unit) in command.units.iter().enumerate() {
            let object = self.object_path(index, unit);
            let keys = self.store.keys(&command.flags, unit);
            if let Some(said) = self.store.take(&keys, &object) {
                self.said.push(said.as_bytes());
                continue;
            }
            let code = self.compile(command, unit, &object)?;
            failed = failed.or((code != 0).then_some(code));
        }
        self.say()?;
        Ok(failed.unwrap_or(0))
    }

    /// Do the work of `command` on `unit`, and return the compiler's exit code:
    /// put its object at `object`, or check it. A check that passed is kept as
    /// an object is, with an empty file in its place.
    fn compile(&mut self, command: &CompileCommand, unit: &Unit, object: &Path) -> io::Result<i32> {
        let mut flags = command.flags.clone();
        let checks = command.action == Action::Check;
        if checks {
            flags.push("-fsyntax-only".to_owned());
        }
        let keys = self.store.keys(&flags, unit);
        let mut kept = self.store.take(&keys, object);
        let mut _lock = None;
        if kept.is_none() {
            _lock = Some(self.store.lock(&keys)?);
            kept = self.store.take(&keys, object);
        }
        if let Some(said) = kept {
            self.said.push(said.as_bytes());
            return Ok(0);
        }

        self.store.before_compile(&keys);
        let depfile = object.with_extension("d");
        fs::write(&depfile, "")?;
        let started = fs::metadata(&depfile)?.modified()?;
        let mut compiler = self.compiler();
        compiler.args(&flags);
        if self.is_clang() {
            // A word for the link alone, which this module takes for one of both.
            compiler.arg("-Wno-unused-command-line-argument");
        }
        if let Some(language) = &unit.language {
            compiler.args(["-x", language]);
        }
        compiler
            .args(["-MD", "-MT", "unit", "-MF"])
            .arg(&depfile)
            .arg(&unit.source);
        if checks {
            fs::write(object, "")?;
        } else {
            compiler.args([Path::new("-c"), Path::new("-o"), object]);
        }
        let output = output_of(&mut compiler)?;
        io::stdout().write_all(&output.stdout.bytes)?;
        let said = output.stderr;
        self.said.push(&said.bytes);
        // An object is kept with all that was said about it.
        if output.status.success() && !said.truncated {
            // One that cannot be kept still links.
            let _ = self
                .store
                .keep(&keys, object, &depfile, &said.bytes, started);
        }
        Ok(exit_code(output.status))
    }

    fn link(&mut self, command: &CompileCommand, objects: &[PathBuf]) -> io::Result<i32> {
        let mut linker = self.compiler();
        if self.is_clang() {
            linker.arg("-Qunused-arguments");
        }
        linker.args(command.link.iter().map(|word| match word {
            LinkWord::Word(word) => OsStr::new(word),
            LinkWord::Object(unit) => objects[*unit].as_os_str(),
        }));
        self.say()?;
        linker.status().map(exit_code)
    }

    /// The place of the object of the unit at `index`: named for its source, as
    /// the linker names it when a symbol is missing.
    fn object_path(&self, index: usize, unit: &Unit) -> PathBuf {
        let stem = Path::new(&unit.source).file_stem().unwrap_or_default();
        let name = format!("{}-{index}.o", stem.to_string_lossy());
        self.scratch.path().join(name)
    }

    fn compiler(&self) -> Command {
        let mut command = Command::new(self.compiler);
        command.arg0(self.name).current_dir(self.cwd);
        command
    }

    fn is_clang(&self) -> bool {
        family_from_name(self.name) == Some(CompilerFamily::Clang)
    }

    fn say(&mut self) -> io::Result<()> {
        io::stderr().write_all(&self.said.take().bytes)
    }
}

/// Run `compiler` to its end and keep as much of what it prints as of the output
/// of any other program: a source can make it print without end.
fn output_of(compiler: &mut Command) -> io::Result<ChildOutput> {
    let child = compiler
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let keep = Keep::Ends(max_stream_bytes());
    output_within(child, Duration::MAX, keep, false)
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::storage::{WorkDirBudget, DEFAULT_MAX_WORK_DIR_MIB};
    use crate::object_cache::DIR;
    use crate::test_support::TestDir;
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    /// A target that finishes can find the work directory at its ceiling while
    /// the sources of the other targets compile. The kept objects go, and what
    /// these builds are writing stays.
    #[test]
    fn a_compile_goes_on_when_the_kept_objects_give_way() {
        let work = TestDir::new("objects give way");
        let compiler = work.join("clang");
        // Compiles until it is told to end, or for twenty seconds.
        fs::write(
            &compiler,
            "#!/bin/sh\n\
             for word; do\n\
             \x20 case $option in -o) object=$word ;; -MF) list=$word ;; esac\n\
             \x20 option=$word\n\
             done\n\
             : > compiling\n\
             for _ in $(seq 2000); do [ -e go ] && break; sleep 0.01; done\n\
             echo 'unit: part.c' > \"$list\" && echo object > \"$object\"\n",
        )
        .unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(work.join("part.c"), "").unwrap();
        let cache = work.join(DIR);
        let build = || {
            let args = ["-c", "-o", "part.o", "part.c"].map(OsString::from);
            let command = CompileCommand::parse(&args).unwrap();
            let limit = DEFAULT_MAX_WORK_DIR_MIB << 20;
            Launcher::new("clang", &compiler, &work, &cache, limit)
                .and_then(|launcher| launcher.run(&command))
                .unwrap()
        };
        let budget = WorkDirBudget::new(&work, 2).unwrap();
        std::thread::scope(|scope| {
            let building = scope.spawn(build);
            while !work.join("compiling").exists() && !building.is_finished() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let kept = cache.join("units/other.o");
            fs::write(&kept, vec![1_u8; 3 << 20]).unwrap();
            let full = budget.checkpoint(&work, "H-FINISHED");
            fs::write(work.join("go"), "").unwrap();
            assert!(!full.unwrap(), "2 MiB, of which the objects take 3");
            assert!(!kept.exists());
            assert_eq!(building.join().unwrap(), 0, "the build has failed");
        });
        assert_eq!(fs::read(work.join("part.o")).unwrap(), b"object\n");
    }
}
