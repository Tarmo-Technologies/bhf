// SPDX-License-Identifier: Apache-2.0

//! The compile flags the settings of an editor give a source: all there are
//! when nothing else describes its build, and else what the build files, as
//! bhf reads them without running anything, leave out.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::compile_db::CompileDatabase;
use super::BUILD_CONTEXT_LDFLAG_PREFIX;

/// Environment variable naming the compile database `bhf auto` wrote from the
/// editor's settings, consulted last and for compile flags only: it lists every
/// source of a workspace, which says nothing on which of them make one library.
pub(crate) const EDITOR_COMPILE_DB_ENV: &str = "BHF_EDITOR_COMPILE_DB";

/// The build-context provenance of a source whose build files say nothing bhf
/// can read, while the settings of the editor do.
pub(crate) const EDITOR_SETTINGS: &str = "editor_settings";

/// Options whose value may be the next argument.
const WITH_VALUE: [&str; 8] = [
    "-D",
    "-I",
    "-U",
    "-idirafter",
    "-imacros",
    "-include",
    "-iquote",
    "-isystem",
];

/// What the settings have to do with the harness that a thread builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    None,
    /// They gave it a flag.
    Used,
    /// It is built as if there were none.
    Ignored,
}

thread_local! {
    static PART: Cell<Part> = const { Cell::new(Part::None) };
}

/// Run `build`, and say whether the settings gave it any flag.
pub(crate) fn watching_settings<T>(build: impl FnOnce() -> T) -> (T, bool) {
    PART.set(Part::None);
    let built = build();
    (built, PART.get() == Part::Used)
}

/// Run `build` as if the editor had no settings.
pub(crate) fn without_settings<T>(build: impl FnOnce() -> T) -> T {
    /// A panic in `build` ends one harness and not the thread.
    struct Restore(Part);
    impl Drop for Restore {
        fn drop(&mut self) {
            PART.set(self.0);
        }
    }
    let _restore = Restore(PART.replace(Part::Ignored));
    build()
}

/// What the settings say of one source.
struct Entry {
    flags: Vec<String>,
    /// Whether a build file describes the source too, so that `flags` are only
    /// what that may lack.
    is_addition: bool,
    /// Whether the build of the source may define more macros than `flags`.
    is_supposed: bool,
}

/// The flags of `source` when the settings are all that describes its build.
pub(super) fn all_flags(source: &Path) -> Result<Vec<String>> {
    let entry = entry_of(source)?.filter(|entry| !entry.is_addition);
    let flags = entry.map(|entry| entry.flags).unwrap_or_default();
    if !flags.is_empty() {
        PART.set(Part::Used);
    }
    Ok(flags)
}

/// Whether [`all_flags`] of `source` are what an editor supposes, and its build
/// may define more macros.
pub(crate) fn are_flags_supposed(source: &Path) -> bool {
    matches!(entry_of(source), Ok(Some(entry)) if entry.is_supposed)
}

/// Add to `flags`, which the build files give `source`, what only the settings
/// know. Returns whether there was anything.
pub(super) fn add_missing_flags(source: &Path, flags: &mut Vec<String>) -> bool {
    let known = flags.len();
    match entry_of(source) {
        Ok(Some(entry)) => add_new(flags, &entry.flags),
        Ok(None) => {}
        Err(error) => bhfeprintln!(
            "warning: skipped the editor's settings for {}: {error:#}",
            source.display()
        ),
    }
    let is_new = flags.len() > known;
    if is_new {
        PART.set(Part::Used);
    }
    is_new
}

fn entry_of(source: &Path) -> Result<Option<Entry>> {
    if PART.get() == Part::Ignored {
        return Ok(None);
    }
    let Some(path) = std::env::var_os(EDITOR_COMPILE_DB_ENV).map(PathBuf::from) else {
        return Ok(None);
    };
    let database = CompileDatabase::open(&path)?;
    Ok(database.row_for(source).map(|row| Entry {
        flags: database.flags_of(row, true),
        is_addition: database.is_addition(row),
        is_supposed: database.is_supposed(row),
    }))
}

/// Add those of the `offered` flags to `flags` that say something new: a macro
/// that `flags` neither define nor undefine, a language standard when they
/// have none, and any other option they do not have.
fn add_new(flags: &mut Vec<String>, offered: &[String]) {
    let mut known: BTreeSet<String> = options(flags)
        .iter()
        .map(|option| subject(option))
        .collect();
    for option in options(offered) {
        // The other entries of this kind say where flags come from.
        let is_note = option[0].starts_with('@');
        if is_note && !option[0].starts_with(BUILD_CONTEXT_LDFLAG_PREFIX) {
            continue;
        }
        if known.insert(subject(option)) {
            flags.extend_from_slice(option);
        }
    }
}

/// `flags`, each with the value it takes from the next argument.
fn options(flags: &[String]) -> Vec<&[String]> {
    let mut options = Vec::new();
    let mut rest = flags;
    while let Some(first) = rest.first() {
        let length = if WITH_VALUE.contains(&first.as_str()) {
            2
        } else {
            1
        };
        let (option, after) = rest.split_at(length.min(rest.len()));
        options.push(option);
        rest = after;
    }
    options
}

/// What an `option` decides: two with the same subject say the same thing or
/// contradict each other.
fn subject(option: &[String]) -> String {
    let text = option.concat();
    let definition = text.strip_prefix("-D").or_else(|| text.strip_prefix("-U"));
    match definition {
        Some(definition) => format!("-D{}", defined_macro(definition)),
        None if text.starts_with("-std=") => "-std=".to_owned(),
        None => text,
    }
}

/// The macro that the value of a `-D` or `-U` option is for: `min` of
/// `min(a,b)=...`.
pub(crate) fn defined_macro(definition: &str) -> &str {
    definition.split(['=', '(']).next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::{
        c_build_flags_for_source, compile_database_flags_for_source, cpp_build_context_for_source,
        BUILD_CONTEXT_PROVENANCE_PREFIX, STATICALLY_RECOVERED_CMAKE,
    };
    use super::*;

    fn owned(flags: &[&str]) -> Vec<String> {
        flags.iter().map(|flag| (*flag).to_owned()).collect()
    }

    #[test]
    fn only_what_the_build_does_not_say_is_added() {
        let library = format!("{BUILD_CONTEXT_LDFLAG_PREFIX}-lz");
        let mut flags = owned(&[
            "-DMODE=1", "-U", "LEGACY", "-D", "WIDE", "-I", "/lib/inc", "-std=c99",
        ]);
        let build = flags.clone();
        add_new(
            &mut flags,
            &owned(&[
                "@bhf-build-context-compiler=clang",
                "-DMODE=2",
                "-DLEGACY",
                "-UWIDE",
                "-D",
                "EXTRA=a b",
                "-std=c11",
                "-I",
                "/lib/inc",
                "-idirafter",
                "/app/inc",
                "-include",
                "/app/pre.h",
                "-idirafter",
                "/app/inc",
                "-funsigned-char",
                &library,
            ]),
        );
        assert_eq!(flags[..build.len()], build);
        assert_eq!(
            flags[build.len()..],
            owned(&[
                "-D",
                "EXTRA=a b",
                "-idirafter",
                "/app/inc",
                "-include",
                "/app/pre.h",
                "-funsigned-char",
                &library,
            ])
        );
        let mut flags = Vec::new();
        add_new(&mut flags, &owned(&["-std=c11", "-std=c99"]));
        assert_eq!(flags, ["-std=c11"]);
        let mut flags = owned(&["-Dmin(a)=a"]);
        add_new(&mut flags, &owned(&["-Dmin(x)=x", "-Dmin=3", "-Dminute"]));
        assert_eq!(flags, ["-Dmin(a)=a", "-Dminute"]);
    }

    /// A database of the settings, as the import writes it. It is the only one
    /// here with rows for the files of this test, so tests of other sources that
    /// run beside it see no difference.
    #[test]
    fn a_build_file_goes_before_the_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let write = |file: &str, text: &str| {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        for file in [
            "lib/a.c",
            "lib/b.cpp",
            "meson/c.c",
            "meson/d.cpp",
            "own/e.c",
            "own/f.c",
            "own/g.cpp",
        ] {
            write(file, "");
        }
        write(
            "lib/CMakeLists.txt",
            "add_library(codec a.c b.cpp)\ntarget_compile_definitions(codec PRIVATE MODE=1)\n",
        );
        write("meson/meson.build", "project('x', 'c')\n");
        let row = |file: &str, build: Option<&str>| {
            let mut row = serde_json::json!({
                "directory": root,
                "file": file,
                "arguments": ["clang", "-DMODE=2", "-DEXTRA", "-idirafter", root, "-c", file],
                "bhf_link_libraries": ["z.lib"],
            });
            if let Some(build) = build {
                row["bhf_adds_to"] = build.into();
            }
            row
        };
        let supposed = |file: &str| {
            let mut row = row(file, None);
            row["bhf_is_supposed"] = true.into();
            row
        };
        let database = root.join("settings.json");
        let rows = [
            row("lib/a.c", Some("lib/CMakeLists.txt")),
            row("lib/b.cpp", Some("lib/CMakeLists.txt")),
            row("meson/c.c", Some("meson/meson.build")),
            row("meson/d.cpp", Some("meson/meson.build")),
            row("own/e.c", None),
            supposed("own/f.c"),
            supposed("own/g.cpp"),
        ];
        std::fs::write(&database, serde_json::to_vec(&rows).unwrap()).unwrap();
        std::env::set_var(EDITOR_COMPILE_DB_ENV, &database);

        let provenance = |name: &str| format!("{BUILD_CONTEXT_PROVENANCE_PREFIX}{name}");
        let library = format!("{BUILD_CONTEXT_LDFLAG_PREFIX}-lz");
        let dir = harness_gen::build_safety::make_path(root);
        let added = ["-DEXTRA", "-idirafter", &dir, &library];
        let c_flags = |file: &str| c_build_flags_for_source(&root.join(file));
        assert_eq!(
            c_flags("lib/a.c"),
            owned(
                &[
                    &["-DMODE=1"],
                    &added[..],
                    &[&provenance(STATICALLY_RECOVERED_CMAKE)]
                ]
                .concat()
            )
        );
        assert_eq!(
            c_flags("meson/c.c"),
            owned(&[&["-DMODE=2"], &added[..], &[&provenance(EDITOR_SETTINGS)]].concat())
        );
        let own = c_flags("own/e.c");
        assert!(own.contains(&"-DMODE=2".to_owned()), "{own:?}");
        assert!(
            own.contains(&provenance("exact_tu_compile_database")),
            "{own:?}"
        );
        let supposed = c_flags("own/f.c");
        assert!(supposed.contains(&"-DMODE=2".to_owned()), "{supposed:?}");
        assert!(
            supposed.contains(&provenance(EDITOR_SETTINGS)),
            "{supposed:?}"
        );

        let context = |file: &str| cpp_build_context_for_source(&root.join(file));
        let cmake = context("lib/b.cpp");
        assert_eq!(cmake.provenance, "cmake");
        assert_eq!(
            cmake.compile_flags,
            owned(&[&["-DMODE=1"], &added[..]].concat())
        );
        let meson = context("meson/d.cpp");
        assert_eq!(meson.provenance, EDITOR_SETTINGS);
        assert_eq!(
            meson.compile_flags,
            owned(&[&["-DMODE=2"], &added[..]].concat())
        );
        let supposed = context("own/g.cpp");
        let said = (&*supposed.provenance, &*supposed.confidence);
        assert_eq!(said, (EDITOR_SETTINGS, "low"));
        assert!(supposed.compile_flags.contains(&"-DMODE=2".to_owned()));

        // The macros discovery reads a source with must be all it is compiled
        // with, or it misses functions.
        let known = |file: &str| compile_database_flags_for_source(&root.join(file));
        assert!(known("lib/a.c").is_empty() && known("meson/d.cpp").is_empty());
        assert!(known("own/e.c").contains(&"-DEXTRA".to_owned()));
        assert!(!are_flags_supposed(&root.join("own/e.c")));
        assert!(are_flags_supposed(&root.join("own/f.c")));

        // A harness can be built without them.
        for (file, uses_settings) in [("lib/a.c", true), ("own/e.c", true), ("lib/x.c", false)] {
            let (with, is_used) = watching_settings(|| c_flags(file));
            assert_eq!(is_used, uses_settings, "{file}");
            assert_eq!(with.contains(&"-DEXTRA".to_owned()), uses_settings);
            let (without, is_used) = watching_settings(|| without_settings(|| c_flags(file)));
            assert!(
                !is_used && !without.contains(&"-DEXTRA".to_owned()),
                "{file}"
            );
        }
        let failed = std::panic::catch_unwind(|| without_settings(|| panic!("in a harness")));
        assert!(failed.is_err() && c_flags("own/e.c") == own);
    }
}
