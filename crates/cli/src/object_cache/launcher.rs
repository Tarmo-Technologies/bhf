// SPDX-License-Identifier: Apache-2.0

//! The compiler's part of a command, done with the objects at hand.

use super::command::{Action, CompileCommand, LinkWord, Unit};
use super::store::Store;
use harness_gen::compiler_family::{family_from_name, CompilerFamily};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

pub(super) struct Launcher<'a> {
    /// The name the compiler was called by.
    name: &'a str,
    compiler: &'a Path,
    cwd: &'a Path,
    store: Store,
    scratch: tempfile::TempDir,
    /// What the compiles said, held back until none of them can fail in a way
    /// that hands the whole command to the compiler.
    said: Vec<u8>,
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
            said: Vec::new(),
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
                self.said.extend(said.into_bytes());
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
            self.said.extend(said.into_bytes());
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
        let output = compiler.output()?;
        io::stdout().write_all(&output.stdout)?;
        self.said.extend(&output.stderr);
        if output.status.success() {
            // One that cannot be kept still links.
            let _ = self
                .store
                .keep(&keys, object, &depfile, &output.stderr, started);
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
        io::stderr().write_all(&std::mem::take(&mut self.said))
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}
