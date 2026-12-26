// SPDX-License-Identifier: Apache-2.0

//! The compile flags of one source: those of the task that compiles it, and
//! those the settings of its folder add.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use harness_gen::build_safety::make_path;

use super::headers::NeededDirs;
use super::properties::Properties;
use super::tasks::Compile;
use crate::generate_harness::defined_macro;

/// Macros the C/C++ extension writes into every new configuration for Windows,
/// whatever the build defines.
const EDITOR_MACROS: [&str; 3] = ["_DEBUG", "UNICODE", "_UNICODE"];

/// What the settings of a folder give each of its sources.
pub(super) struct FolderFlags<'a> {
    pub root: &'a Path,
    pub properties: &'a Properties,
    pub forced_includes: Vec<PathBuf>,
}

impl FolderFlags<'_> {
    /// The flags of a `source` that no task compiles, whose includes need the
    /// directories `needed`.
    pub(super) fn alone(&self, source: &Path, needed: &NeededDirs) -> Vec<String> {
        let mut flags = Vec::new();
        for dir in &self.properties.include_dirs {
            flags.push(format!("-I{}", make_path(dir)));
        }
        flags.extend(
            self.properties
                .defines
                .iter()
                .map(|name| format!("-D{name}")),
        );
        add_paths(&mut flags, "-include", &self.forced_includes);
        flags.extend(self.standard(source));
        add_paths(&mut flags, "-iquote", &needed.quoted);
        add_paths(&mut flags, "-idirafter", &needed.angled);
        flags.extend(self.arguments(source));
        flags
    }

    /// The flags of a `source` that `command` compiles. The include
    /// directories of the settings come after all others, so that they hide no
    /// header of the build. Macros are added only to a command that may lack
    /// some.
    pub(super) fn after(
        &self,
        command: &Compile,
        source: &Path,
        needed: &NeededDirs,
    ) -> Vec<String> {
        let mut flags = command.flags_for(source);
        if !flags.iter().any(|flag| flag.starts_with("-std=")) {
            flags.extend(self.standard(source));
        }
        if !command.is_complete {
            self.add_macros(&mut flags);
            flags.extend(self.arguments(source));
        }
        self.add_last_dirs(&mut flags, needed);
        flags
    }

    /// What the build file that describes a `source`, which `command` may
    /// compile too, can lack: macros and include directories. A language
    /// standard is none of it: a build without one takes the compiler's own.
    pub(super) fn beside_build(
        &self,
        command: Option<&Compile>,
        source: &Path,
        needed: &NeededDirs,
    ) -> Vec<String> {
        let mut flags = command.map_or(Vec::new(), |command| command.flags_for(source));
        if command.is_none_or(|command| !command.is_complete) {
            self.add_macros(&mut flags);
        }
        self.add_last_dirs(&mut flags, needed);
        flags
    }

    /// Add the macros that `flags` do not name and that the editor did not
    /// make up, and the headers that go before every source.
    fn add_macros(&self, flags: &mut Vec<String>) {
        let named: HashSet<&str> = flags.iter().filter_map(|flag| macro_name(flag)).collect();
        let missing = self.properties.defines.iter().filter(|define| {
            let name = defined_macro(define);
            !EDITOR_MACROS.contains(&name) && !named.contains(name)
        });
        let missing: Vec<String> = missing.map(|define| format!("-D{define}")).collect();
        flags.extend(missing);
        add_paths(flags, "-include", &self.forced_includes);
    }

    /// Add the include directories, to be searched after all others.
    fn add_last_dirs(&self, flags: &mut Vec<String>, needed: &NeededDirs) {
        let own = &self.properties.include_dirs;
        for dirs in [own, &needed.quoted, &needed.angled] {
            add_paths(flags, "-idirafter", dirs);
        }
    }

    fn standard(&self, source: &Path) -> Option<String> {
        let standard = self.properties.standard_for(source)?;
        Some(format!("-std={standard}"))
    }

    fn arguments<'s>(&'s self, source: &'s Path) -> impl Iterator<Item = String> + 's {
        let arguments = self.properties.compiler_args.iter();
        arguments.filter(|flag| fits(flag, source)).cloned()
    }
}

/// Whether `source` is C++; unknown for a `.h`, which may be of either
/// language.
pub(super) fn is_cpp(source: &Path) -> Option<bool> {
    match source.extension()?.to_str()? {
        "c" => Some(false),
        "h" => None,
        _ => Some(true),
    }
}

/// Whether `flag` may be given for `source`: a language standard only for a
/// source of its language.
pub(super) fn fits(flag: &str, source: &Path) -> bool {
    flag.strip_prefix("-std=")
        .is_none_or(|standard| is_cpp(source) == Some(standard.contains("++")))
}

/// The macro a `-D` or `-U` flag names.
fn macro_name(flag: &str) -> Option<&str> {
    let definition = flag
        .strip_prefix("-D")
        .or_else(|| flag.strip_prefix("-U"))?;
    Some(defined_macro(definition))
}

fn add_paths(flags: &mut Vec<String>, option: &str, paths: &[PathBuf]) {
    for path in paths {
        flags.extend([option.to_owned(), make_path(path)]);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    /// The settings and a command may have thousands of macros each, and the
    /// command thousands of sources.
    #[test]
    fn many_macros_are_told_apart_at_once() {
        const OWN: usize = 10_000;
        const COMMAND: usize = 20_000;
        let named = |start: &str, count: usize| -> Vec<String> {
            (0..count).map(|index| format!("{start}{index}")).collect()
        };
        let properties = Properties {
            defines: named("M", OWN),
            ..Properties::default()
        };
        let folder = FolderFlags {
            root: Path::new("/tree"),
            properties: &properties,
            forced_includes: Vec::new(),
        };
        let command = Compile::of_options([named("-UN", COMMAND), named("-DM", 10)].concat());
        let started = Instant::now();
        for _ in 0..60 {
            let flags = folder.after(&command, Path::new("a.c"), &NeededDirs::default());
            assert_eq!(flags.len(), COMMAND + OWN);
            assert_eq!(flags.last().unwrap(), "-DM9999");
        }
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }
}
