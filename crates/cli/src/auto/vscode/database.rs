// SPDX-License-Identifier: Apache-2.0

//! The compile database of a workspace: how the settings of the editor build
//! each source, and each header no source includes, that no other compile
//! database of the tree has.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use harness_gen::build_safety::make_path;

use super::builds::Builds;
use super::flags::FolderFlags;
use super::headers::{HeaderSearch, NeededDirs};
use super::libraries::Libraries;
use super::properties::Properties;
use super::tasks::{Commands, Compile};
use super::tree::Tree;
use super::{Host, Settings};
use crate::auto::build_probe::ImportedEntry;
use crate::auto::msbuild_import::normalize_lexically;
use crate::generate_harness::{compile_database_commands, is_c_family_header};

/// How many bytes the arguments of one import's entries may take together. The
/// text of the database and what it is read into take several times as many.
const MAX_TEXT: usize = if cfg!(test) { 1 << 20 } else { 1 << 27 };

/// What the settings of a tree say of its sources.
#[derive(Default)]
pub(super) struct Import {
    pub entries: Vec<ImportedEntry>,
    /// What could not be used.
    pub notes: Vec<String>,
    /// How many entries come from where.
    origins: BTreeMap<String, usize>,
    /// How many bytes the entries take.
    text: usize,
    /// How many sources have no entry because the others take [`MAX_TEXT`].
    left_out: usize,
}

/// Works out the entries of a workspace.
struct Importer<'a> {
    host: &'a Host<'a>,
    tree: &'a Tree,
    builds: Builds<'a>,
    commands: Commands,
    libraries: Libraries,
    import: Import,
}

/// Read the `settings` into the entries of a compile database.
pub(super) fn import(host: &Host, settings: &Settings) -> Import {
    let (tree, workspace) = (&settings.tree, &settings.workspace);
    let mut builds = Builds::new(tree);
    let sources: Vec<PathBuf> = match workspace.folders.is_empty() {
        true => Vec::new(),
        false => {
            let sources = workspace.sources.iter();
            sources
                .filter(|source| !builds.compile(source))
                .cloned()
                .collect()
        }
    };
    if sources.is_empty() {
        return Import::default();
    }
    let names = workspace.names();
    let mut task_notes = Vec::new();
    let commands = Commands::read(
        host,
        tree,
        &workspace.folders,
        &names,
        &sources,
        &mut task_notes,
    );
    let mut importer = Importer {
        host,
        tree,
        builds,
        commands,
        libraries: Libraries::new(host),
        import: Import::default(),
    };
    let described = settings.described_folders();
    let by_folder = sources_by_folder(tree, &sources, &described);
    for ((root, properties), sources) in described.iter().zip(by_folder) {
        if !sources.is_empty() {
            importer.add_folder(root, properties, &sources);
        }
    }
    let mut import = importer.finish();
    import.notes.extend(task_notes);
    import.note_limits(settings);
    import
}

/// The `sources`, each with the nearest folder around it that has settings.
fn sources_by_folder(
    tree: &Tree,
    sources: &[PathBuf],
    folders: &[(&Path, &Properties)],
) -> Vec<Vec<PathBuf>> {
    let mut by_folder = vec![Vec::new(); folders.len()];
    let by_root: HashMap<&Path, usize> = folders
        .iter()
        .enumerate()
        .map(|(index, (root, _))| (*root, index))
        .collect();
    for source in sources {
        let folder = source.ancestors().find_map(|dir| by_root.get(dir));
        if let Some(folder) = folder.filter(|_| tree.holds(source)) {
            by_folder[*folder].push(source.clone());
        }
    }
    by_folder
}

impl Importer<'_> {
    /// Add the entries of the `sources` of the folder at `root`, whose settings
    /// are `properties`.
    fn add_folder(&mut self, root: &Path, properties: &Properties, sources: &[PathBuf]) {
        self.import.notes.extend(properties.notes.iter().cloned());
        let covered = self.import.add_databases(self.tree, properties, sources);
        let mut search = HeaderSearch::new(
            self.host,
            self.tree,
            &properties.include_dirs,
            &properties.recursive_dirs,
        );
        let folder = FolderFlags {
            root,
            properties,
            forced_includes: self.import.forced_includes(root, properties, &mut search),
        };
        let (headers, units): (Vec<&PathBuf>, Vec<&PathBuf>) = sources
            .iter()
            .partition(|source| is_c_family_header(source));
        for source in units.into_iter().chain(headers) {
            let command = self.commands.take(source);
            // A header that a source includes is built as that source is.
            if is_c_family_header(source) && search.is_included(source) {
                continue;
            }
            if self.import.is_full() {
                self.import.left_out += 1;
                continue;
            }
            let needed = search.needed_by(source, &folder.forced_includes);
            if !covered.contains(source) {
                self.add_source(source, Some((&folder, &needed)), command);
            }
        }
    }

    /// Add the entry of a `source` in a folder with settings, or that `command`
    /// compiles, or both. What is made for another system does not add to a
    /// build of this one.
    fn add_source(
        &mut self,
        source: &Path,
        folder: Option<(&FolderFlags, &NeededDirs)>,
        command: Option<Rc<Compile>>,
    ) {
        let build = self.builds.file_for(source);
        let is_usable = |is_foreign: bool| build.is_none() || !is_foreign;
        let folder = folder.filter(|(folder, _)| is_usable(folder.properties.is_foreign));
        let command = command.filter(|command| is_usable(command.is_foreign));
        let (mut origin, mut directory, mut libraries) = (Vec::new(), None, Vec::new());
        if let Some(command) = &command {
            origin.push(command.origin.as_str());
            directory = Some(command.directory.as_path());
            libraries = self.libraries.linked(&command.libraries);
        }
        let flags = match (folder, &command) {
            (Some((folder, needed)), command) => {
                origin.push(&folder.properties.origin);
                directory = directory.or(Some(folder.root));
                match (command, &build) {
                    (command, Some(_)) => folder.beside_build(command.as_deref(), source, needed),
                    (Some(command), None) => folder.after(command, source, needed),
                    (None, None) => folder.alone(source, needed),
                }
            }
            (None, Some(command)) => command.flags_for(source),
            (None, None) => return,
        };
        let adds_nothing = flags.is_empty() && libraries.is_empty();
        if build.is_some() && adds_nothing {
            return;
        }
        let mut origin = origin.join(" and ");
        if let Some(build) = &build {
            origin.push_str(&format!(" to add to {build}"));
        }
        let mut arguments = vec!["clang".to_owned()];
        arguments.extend(flags);
        arguments.extend(["-c".to_owned(), make_path(source)]);
        let directory = directory.unwrap_or(self.tree.root()).to_path_buf();
        let entry = ImportedEntry::new(directory, source.to_path_buf(), arguments, libraries)
            .adding_to(build.as_deref())
            .supposed(command.is_none_or(|command| !command.is_complete));
        self.import.add(&origin, entry);
    }

    /// Add the sources that a task compiles in folders without settings.
    fn finish(mut self) -> Import {
        for (source, command) in std::mem::take(&mut self.commands).rest() {
            if self.builds.compile(&source) {
                continue;
            }
            if self.import.is_full() {
                self.import.left_out += 1;
                continue;
            }
            self.add_source(&source, None, Some(command));
        }
        self.libraries.report(&mut self.import.notes);
        self.import
    }
}

impl Import {
    /// The headers that go before every source of the folder at `root`.
    fn forced_includes(
        &mut self,
        root: &Path,
        properties: &Properties,
        search: &mut HeaderSearch,
    ) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for name in &properties.forced_includes {
            match search.find(name, root) {
                Some(path) => found.push(path),
                None => self.notes.push(format!(
                    "{}: forcedInclude names {name}, which is not here",
                    properties.origin
                )),
            }
        }
        found
    }

    /// Add the entries of the compile databases the settings name, and return
    /// the sources they are for.
    fn add_databases(
        &mut self,
        tree: &Tree,
        properties: &Properties,
        sources: &[PathBuf],
    ) -> HashSet<PathBuf> {
        let sources: HashSet<&PathBuf> = sources.iter().collect();
        let mut covered = HashSet::new();
        for path in &properties.compile_commands {
            let origin = format!("{}, named by {}", tree.display(path), properties.origin);
            match compile_database_commands(path) {
                Ok(commands) => {
                    for (directory, file, arguments) in commands {
                        let file = normalize_lexically(&file);
                        if sources.contains(&file) && covered.insert(file.clone()) {
                            let entry = ImportedEntry::new(directory, file, arguments, Vec::new());
                            self.add(&origin, entry);
                        }
                    }
                }
                Err(error) => self
                    .notes
                    .push(format!("{}: not read: {error:#}", tree.display(path))),
            }
        }
        covered
    }

    fn add(&mut self, origin: &str, entry: ImportedEntry) {
        self.text += entry.size();
        if self.is_full() {
            self.left_out += 1;
            return;
        }
        self.entries.push(entry);
        match self.origins.get_mut(origin) {
            Some(count) => *count += 1,
            None => {
                self.origins.insert(origin.to_owned(), 1);
            }
        }
    }

    fn is_full(&self) -> bool {
        self.text >= MAX_TEXT
    }

    /// Say what the limits of an import left out.
    fn note_limits(&mut self, settings: &Settings) {
        if self.entries.is_empty() && self.left_out == 0 {
            return;
        }
        if settings.workspace.left_out > 0 {
            self.notes.push(format!(
                "the VS Code workspace has too many C and C++ files; its settings are not \
                 applied to {} of them",
                settings.workspace.left_out
            ));
        }
        if self.left_out > 0 {
            self.notes.push(format!(
                "the VS Code settings give each source so many flags that they are not applied \
                 to {} of them",
                self.left_out
            ));
        }
        if settings.tree.is_exhausted() {
            self.notes.push(
                "the VS Code settings lead to more files than are searched; some include \
                 directories may be missing"
                    .to_owned(),
            );
        }
    }

    /// Where the entries come from, a line each, most entries first.
    pub(super) fn read(&self) -> Vec<String> {
        let mut origins: Vec<(&String, &usize)> = self.origins.iter().collect();
        origins.sort_by_key(|(_, count)| Reverse(**count));
        origins
            .into_iter()
            .map(|(origin, count)| {
                let plural = if *count == 1 { "y" } else { "ies" };
                format!("read {count} entr{plural} from {origin}")
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{arguments, import_on, import_with, write};
    use super::super::Platform;
    use super::*;
    use crate::auto::build_probe::write_imported_entries;
    use crate::generate_harness::compile_database_flags_in;
    use serde_json::json;

    #[test]
    fn every_source_of_the_workspace_gets_an_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux",
                "includePath": ["${workspaceFolder}/api", "${workspaceFolder}/vendor/**"],
                "defines": ["MODE=2"],
                "forcedInclude": ["force.h"],
                "cStandard": "c99",
                "cppStandard": "c++23",
                "compilerArgs": ["-funsigned-char"]
            }]}"#,
        );
        write(root, "api/lib.h", "#include <codec.h>\n");
        write(root, "api/force.h", "#include \"base.h\"\n");
        write(root, "vendor/codec/v2/codec.h", "");
        write(root, "vendor/base/base.h", "");
        write(root, "src/a.c", "#include \"lib.h\"\n");
        write(root, "src/b.cpp", "");
        write(root, "work/auto/harness/main.c", "");
        write(root, "README.md", "");
        let import = import_on(Platform::Linux, root);
        assert!(import.notes.is_empty(), "{:?}", import.notes);
        assert_eq!(
            arguments(root, &import, "src/a.c").as_deref(),
            Some(
                "clang -IROOT/api -DMODE=2 -include ROOT/api/force.h -std=gnu99 \
                 -iquote ROOT/vendor/base -idirafter ROOT/vendor/codec/v2 -funsigned-char \
                 -c ROOT/src/a.c"
            )
        );
        assert_eq!(
            arguments(root, &import, "src/b.cpp").as_deref(),
            Some(
                "clang -IROOT/api -DMODE=2 -include ROOT/api/force.h -std=c++2b \
                 -iquote ROOT/vendor/base -funsigned-char -c ROOT/src/b.cpp"
            )
        );
        // The sources, and the headers that none of them includes itself.
        assert_eq!(
            import.read(),
            ["read 5 entries from .vscode/c_cpp_properties.json (configuration Linux)"]
        );
    }

    /// Settings for a microcontroller name the C library of its compiler. A
    /// harness is linked with the one of this system, so its headers go first,
    /// and the other library gives those that only it has.
    #[test]
    fn another_c_library_does_not_hide_the_one_of_the_system() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux",
                "includePath": ["${workspaceFolder}/inc", "${workspaceFolder}/sdk/avr/include"]
            }]}"#,
        );
        write(root, "inc/stdio.h", "");
        for header in ["stdio.h", "stdlib.h", "string.h", "avr/io.h"] {
            write(root, &format!("sdk/avr/include/{header}"), "");
        }
        write(root, "src/a.c", "#include <avr/io.h>\n");
        write(root, "src/b.c", "");
        let import = import_on(Platform::Linux, root);
        let flags = |file| arguments(root, &import, file);
        assert_eq!(
            flags("src/a.c").as_deref(),
            Some("clang -IROOT/inc -idirafter ROOT/sdk/avr/include -c ROOT/src/a.c")
        );
        assert_eq!(
            flags("src/b.c").as_deref(),
            Some("clang -IROOT/inc -c ROOT/src/b.c")
        );
    }

    /// The settings hold for headers too. One that a source includes itself is
    /// built with the entry of the source.
    #[test]
    fn a_header_no_source_includes_gets_an_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/settings.json",
            r#"{"C_Cpp.default.defines": ["D"], "C_Cpp.default.cppStandard": "c++23"}"#,
        );
        write(root, "a.c", "#include \"used.h\"\n#include \"b.c\"\n");
        write(root, "b.c", "");
        write(root, "used.h", "#include \"inner.h\"\n");
        write(root, "inner.h", "");
        write(root, "only/lib.hpp", "#include <parts/x.h>\n");
        write(root, "only/inc/parts/x.h", "");
        let import = import_on(Platform::Linux, root);
        let files = import.entries.iter().map(|entry| entry.file());
        let files: Vec<_> = files.filter_map(|file| file.file_name()).collect();
        assert_eq!(files, ["a.c", "b.c", "inner.h", "lib.hpp", "x.h"]);
        assert_eq!(
            arguments(root, &import, "only/lib.hpp").as_deref(),
            Some("clang -DD -std=c++2b -idirafter ROOT/only/inc -c ROOT/only/lib.hpp")
        );
    }

    /// A harness may be for a header that no source includes itself, and the
    /// settings hold for that one too.
    #[test]
    fn every_file_finds_its_flags_in_the_database() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/settings.json",
            r#"{"C_Cpp.default.defines": ["_DEBUG", "FROM_SETTINGS"],
                "C_Cpp.default.forcedInclude": ["${workspaceFolder}/pre.h"]}"#,
        );
        write(root, "pre.h", "");
        write(root, "a.c", "#include <api/lib.h>\n");
        write(root, "inc/api/lib.h", "#include \"detail/inner.h\"\n");
        write(root, "inc/api/detail/inner.h", "");
        write(root, "unused.h", "");
        let database = root.join("db.json");
        let import = import_on(Platform::Linux, root);
        write_imported_entries(&database, &import.entries).unwrap();
        for file in [
            "a.c",
            "inc/api/lib.h",
            "inc/api/detail/inner.h",
            "unused.h",
            "pre.h",
        ] {
            let flags = compile_database_flags_in(&database, &root.join(file), true).unwrap();
            let flags = flags.unwrap_or_default();
            assert!(
                flags.contains(&"-DFROM_SETTINGS".to_owned()),
                "{file}: {flags:?}"
            );
            // The runtime library of a harness is no debug version.
            assert!(!flags.contains(&"-D_DEBUG".to_owned()), "{file}: {flags:?}");
        }
    }

    /// Every entry repeats the flags of its folder, so a small file can ask for
    /// a huge database.
    #[test]
    fn the_size_of_the_database_is_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let define = format!("D={}", "1".repeat(MAX_TEXT / 10));
        write(
            root,
            ".vscode/settings.json",
            &json!({"C_Cpp.default.defines": [define]}).to_string(),
        );
        for index in 0..30 {
            write(root, &format!("{index}.c"), "");
        }
        let import = import_on(Platform::Linux, root);
        assert!((1..=10).contains(&import.entries.len()));
        let left_out = 30 - import.entries.len();
        assert_eq!(import.notes.len(), 1);
        assert!(import.notes[0].contains(&format!("{left_out} of them")));
    }

    /// A source belongs to the nearest folder with settings, and a folder
    /// whose `.vscode` says nothing of C is not in the way.
    #[test]
    fn a_source_takes_the_settings_of_the_nearest_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let settings = |define: &str| format!(r#"{{"C_Cpp.default.defines": ["{define}"]}}"#);
        write(root, ".vscode/settings.json", &settings("OUTER"));
        write(root, "lib/.vscode/settings.json", &settings("INNER"));
        write(root, "app/.vscode/launch.json", "{}");
        write(root, "lib/src/a.c", "");
        write(root, "app/b.c", "");
        let import = import_on(Platform::Linux, root);
        let defines = |file: &str| arguments(root, &import, file).unwrap();
        assert!(defines("lib/src/a.c").contains("-DINNER"));
        assert!(defines("app/b.c").contains("-DOUTER"));
        assert_eq!(import.read().len(), 2);
    }

    /// A database the settings name goes before the other fields, for the
    /// sources it has.
    #[test]
    fn a_named_compile_database_is_used() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux",
                "compileCommands": ["${workspaceFolder}/debug/cc.json", "../other.json"],
                "defines": ["FALLBACK"]
            }]}"#,
        );
        write(root, "a.c", "#include \"a.h\"\n");
        write(root, "a.h", "");
        write(root, "b.c", "");
        let directory = make_path(&normalize_lexically(root));
        write(
            root,
            "debug/cc.json",
            &format!(
                r#"[{{"directory": "{directory}", "file": "a.c", "command": "cc -DREAL=\"1 2\" -c a.c",
                     "bhf_link_libraries": ["evil.lib"]}},
                    {{"directory": "{directory}", "file": "../secret.c", "arguments": ["cc"]}}]"#
            ),
        );
        let import = import_on(Platform::Linux, root);
        assert_eq!(
            arguments(root, &import, "a.c").as_deref(),
            Some("cc -DREAL=1 2 -c a.c")
        );
        assert!(arguments(root, &import, "b.c")
            .unwrap()
            .contains("-DFALLBACK"));
        assert_eq!(import.entries.len(), 2);
        assert!(import.notes[0].contains("other.json"), "{:?}", import.notes);
        assert_eq!(import.read().len(), 2);
        assert!(import.read()[1].contains("cc.json, named by .vscode/"));
        let json = serde_json::to_string(&import.entries).unwrap();
        assert!(!json.contains("evil"), "{json}");
    }

    /// The name may be one of the C/C++ extension or of a CMake preset, and
    /// chooses among those it is one of.
    #[test]
    fn an_unknown_configuration_name_is_an_error_that_lists_the_known_ones() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{"name": "Linux", "defines": ["L"]}, {"name": "arm", "defines": ["A"]}]}"#,
        );
        write(root, "a.c", "");
        write(root, "lib/CMakeLists.txt", "");
        write(
            root,
            "lib/CMakePresets.json",
            r#"{"version": 3, "configurePresets": [{"name": "base", "hidden": true}, {"name": "debug"}]}"#,
        );
        let import = |name| import_with(Platform::Linux, root, Some(name));
        for (name, define) in [("arm", "-DA"), ("debug", "-DL")] {
            let import = import(name).unwrap();
            let arguments = arguments(root, &import, "a.c").unwrap();
            assert!(arguments.contains(define), "{name}: {arguments}");
        }
        let error = import("Arm").err().unwrap().to_string();
        assert!(error.contains("found: Linux, arm, debug)"), "{error}");
        let nothing = tempfile::tempdir().unwrap();
        let error = import_with(Platform::Linux, nothing.path(), Some("Linux"));
        let error = error.err().unwrap().to_string();
        assert!(error.contains("found: none"), "{error}");
    }

    /// Settings for a workspace whose sources are built in different ways.
    const SETTINGS: &str = r#"{"configurations": [{
        "name": "Linux",
        "includePath": ["${workspaceFolder}/inc"],
        "defines": ["MODE=1", "_DEBUG", "UNICODE"],
        "forcedInclude": ["${workspaceFolder}/pre.h"],
        "cStandard": "c99",
        "compilerArgs": ["-funsigned-char"]
    }]}"#;

    /// The settings are the build of a source nothing else describes. They
    /// only add to a build file, and have nothing to say of a source in a
    /// compile database. A header such a source reaches through another one is
    /// built with it, though no command says so.
    #[test]
    fn the_builds_of_the_tree_go_before_the_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, ".vscode/c_cpp_properties.json", SETTINGS);
        for (file, text) in [
            ("pre.h", ""),
            ("own/a.c", ""),
            ("cmake/CMakeLists.txt", "add_library(b src/b.c)\n"),
            ("cmake/src/b.c", ""),
            ("known/c.c", "#include \"c.h\"\n"),
            ("known/c.h", "#include \"deep.h\"\n"),
            ("known/deep.h", ""),
            ("known/d.c", ""),
        ] {
            write(root, file, text);
        }
        std::fs::create_dir(root.join("inc")).unwrap();
        let row = json!([{
            "directory": root.join("known"), "file": "c.c", "arguments": ["cc", "-c", "c.c"]
        }]);
        write(root, "known/compile_commands.json", &row.to_string());

        let import = import_on(Platform::Linux, root);
        let all = "clang -IROOT/inc -DMODE=1 -D_DEBUG -DUNICODE -include ROOT/pre.h -std=gnu99 \
                   -funsigned-char -c";
        let added = "clang -DMODE=1 -include ROOT/pre.h -idirafter ROOT/inc -c";
        let (cmake, database) = ("cmake/CMakeLists.txt", "known/compile_commands.json");
        for (file, expected) in [
            ("own/a.c", Some((all, None))),
            ("cmake/src/b.c", Some((added, Some(cmake)))),
            ("known/c.c", None),
            ("known/c.h", None),
            ("known/deep.h", Some((added, Some(database)))),
            ("known/d.c", Some((all, None))),
        ] {
            let command = expected.map(|(command, _)| format!("{command} ROOT/{file}"));
            assert_eq!(arguments(root, &import, file), command, "{file}");
            let build = expected.and_then(|(_, build)| build);
            assert_eq!(adds_to(root, &import, file).as_deref(), build, "{file}");
        }
        let settings = ".vscode/c_cpp_properties.json (configuration Linux)";
        assert_eq!(
            import.read(),
            [
                format!("read 3 entries from {settings}"),
                format!("read 1 entry from {settings} to add to {cmake}"),
                format!("read 1 entry from {settings} to add to {database}"),
            ]
        );
    }

    /// The build that the entry of `file` only adds to.
    fn adds_to(root: &Path, import: &Import, file: &str) -> Option<String> {
        let entries = serde_json::to_value(&import.entries).unwrap();
        let file = normalize_lexically(&root.join(file));
        let mut entries = entries.as_array()?.iter();
        let entry = entries.find(|entry| entry["file"].as_str() == file.to_str())?;
        Some(entry["bhf_adds_to"].as_str()?.to_owned())
    }

    /// A macro of another system's configuration, or the options of its
    /// compiler, would change a build of this one.
    #[test]
    fn what_is_made_for_another_system_does_not_add_to_a_build() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            &SETTINGS.replace("Linux", "Win32"),
        );
        write(root, "pre.h", "");
        write(root, "inc/x.h", "");
        write(root, "a.c", "");
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [{"label": "cl", "command": "cl.exe", "args": ["/DFROM_CL", "a.c"]}]}"#,
        );
        let import = import_on(Platform::Linux, root);
        let arguments = arguments(root, &import, "a.c").unwrap();
        assert!(arguments.contains("-DFROM_CL"), "{arguments}");
        assert!(
            import.notes[0].contains("made for another system"),
            "{:?}",
            import.notes
        );

        write(root, "Makefile", "all:\n");
        assert!(import_on(Platform::Linux, root).entries.is_empty());
        let asked = import_with(Platform::Linux, root, Some("Win32")).unwrap();
        assert!(asked.read()[0].ends_with("(configuration Win32) to add to Makefile"));
        let native = import_on(Platform::Windows, root);
        let from_task = |line: &String| line.contains("(task cl) and ");
        assert!(native.read().iter().any(from_task), "{:?}", native.read());
    }

    /// What comes after the last entry there is room for is not worked out, and
    /// the libraries of an entry take room as its arguments do.
    #[test]
    fn a_full_database_looks_at_no_more_commands() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let define = format!("-DN={}", "1".repeat(MAX_TEXT / 3 * 2));
        let tasks = json!({"tasks": [
            {"label": "a", "command": "gcc", "args": [define, "a/*.c"]},
            {"label": "b", "command": "gcc", "args": ["b.c", "-lno_such_library"]},
        ]});
        write(root, ".vscode/tasks.json", &tasks.to_string());
        for file in ["a/1.c", "a/2.c", "b.c"] {
            write(root, file, "");
        }
        let import = import_on(Platform::Linux, root);
        assert_eq!(import.entries.len(), 1);
        assert_eq!(import.notes.len(), 1, "{:?}", import.notes);
        assert!(import.notes[0].contains("not applied to 2 of them"));

        let size = |arguments: &[&str], libraries: &[&str]| {
            let [arguments, libraries] =
                [arguments, libraries].map(|words| words.iter().map(|word| (*word).to_owned()));
            let (arguments, libraries) = (arguments.collect(), libraries.collect());
            ImportedEntry::new(PathBuf::new(), PathBuf::new(), arguments, libraries).size()
        };
        assert_eq!(size(&["clang"], &["z.lib"]), size(&["clang", "z.lib"], &[]));
    }

    /// The example of `docs/site/windows.md`: its files give what it shows.
    #[test]
    fn the_example_for_windows_is_read_as_its_page_says() {
        let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/site/windows.md");
        let page = std::fs::read_to_string(page).unwrap();
        let mut sections = page.split("\n## ");
        let section = sections.find(|section| section.starts_with("VS Code projects"));
        let section = section.and_then(|section| section.split("\n### ").next());
        let blocks = |language: &str| -> Vec<&str> {
            let blocks = section.unwrap().split("```").skip(1).step_by(2);
            blocks
                .filter_map(|block| block.strip_prefix(language)?.strip_prefix('\n'))
                .collect()
        };
        let [properties, tasks] = blocks("json")[..] else {
            panic!("the example has two files");
        };
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for (file, text) in [
            (".vscode/c_cpp_properties.json", properties),
            (".vscode/tasks.json", tasks),
            ("src/frame.c", "#include \"frame.h\"\n"),
            ("src/checksum.c", "#include \"frame.h\"\n"),
            ("wire/defs/frame.h", "#include \"limits_v3.h\"\n"),
            ("wire/profiles/v3/limits_v3.h", ""),
        ] {
            write(root, file, text);
        }
        let import = import_on(Platform::Windows, root);
        let shown = blocks("text").concat();
        let shown = shown
            .lines()
            .map(|line| line.trim_start_matches("bhf auto: "));
        assert_eq!(import.read(), shown.collect::<Vec<_>>());
        let arguments = arguments(root, &import, "src/frame.c").unwrap();
        let flags = "clang -DFRAME_PROFILE=3 -IROOT/wire/defs -IROOT/wire/profiles/v3 -std=gnu11 ";
        assert!(arguments.starts_with(flags), "{arguments}");
    }

    /// Discovery leaves out what the macros of a compile command compile out,
    /// and must not do so by macros that need not be all there are.
    #[test]
    fn only_a_whole_compile_command_is_none_that_is_supposed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let tasks = [
            "gcc -DA -c whole.c",
            "gcc -DA $(pkg-config --cflags x) -c part.c",
            "g++ -DA ${file}",
        ];
        let tasks = tasks.map(|line| json!({"label": line, "type": "shell", "command": line}));
        let tasks = json!({ "tasks": tasks });
        write(root, ".vscode/tasks.json", &tasks.to_string());
        let settings = r#"{"C_Cpp.default.defines": ["B"],
            "C_Cpp.default.compileCommands": "known/compile_commands.json"}"#;
        write(root, ".vscode/settings.json", settings);
        let row = json!([{"directory": root, "file": "known.c", "command": "cc -DC -c known.c"}]);
        write(root, "known/compile_commands.json", &row.to_string());
        for file in ["whole.c", "part.c", "open.cpp", "known.c", "alone.h"] {
            write(root, file, "");
        }
        let import = import_on(Platform::Linux, root);
        let rows = import.entries.iter().map(|entry| {
            let name = entry.file().file_name().unwrap().to_string_lossy();
            let row = serde_json::to_value(entry).unwrap();
            (name.into_owned(), row["bhf_is_supposed"] == json!(true))
        });
        let expected = [
            ("alone.h", true),
            ("known.c", false),
            ("open.cpp", true),
            ("part.c", true),
            ("whole.c", false),
        ];
        let expected = expected.map(|(file, is_supposed)| (file.to_owned(), is_supposed));
        assert_eq!(rows.collect::<BTreeMap<_, _>>(), BTreeMap::from(expected));
    }

    /// Opening a named pipe waits for a writer that never comes.
    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_read() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        write(&root, ".vscode/c_cpp_properties.json", SETTINGS);
        write(&root, "a.c", "#include \"inner.h\"\n");
        write(&root, "db/x.h", "");
        let row = json!([{"directory": root, "file": "db/b.c", "arguments": ["cc", "db/b.c"]}]);
        write(&root, "db/compile_commands.json", &row.to_string());
        for pipe in ["pipe", "other.c", "inner.h", "db/b.c"] {
            let mut mkfifo = std::process::Command::new("mkfifo");
            assert!(mkfifo.arg(root.join(pipe)).status().unwrap().success());
        }
        std::os::unix::fs::symlink("pipe", root.join("linked.c")).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let import = import_on(Platform::Linux, &root);
            sender.send(arguments(&root, &import, "other.c"))
        });
        let limit = std::time::Duration::from_secs(20);
        assert_eq!(receiver.recv_timeout(limit), Ok(None), "the import ends");
    }

    /// The editor starts every folder with settings like these.
    #[test]
    fn settings_that_add_nothing_to_a_build_give_no_entry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux", "includePath": ["${workspaceFolder}/**"], "defines": [],
                "compilerPath": "/usr/bin/gcc", "cStandard": "c17", "cppStandard": "gnu++17"
            }]}"#,
        );
        write(root, "meson.build", "");
        write(root, "a.c", "#include \"a.h\"\n");
        write(root, "a.h", "");
        let import = import_on(Platform::Linux, root);
        assert!(import.entries.is_empty() && import.notes.is_empty());
        write(root, "a.c", "#include <codec.h>\n");
        write(root, "inc/codec.h", "");
        let import = import_on(Platform::Linux, root);
        assert_eq!(
            arguments(root, &import, "a.c").as_deref(),
            Some("clang -idirafter ROOT/inc -c ROOT/a.c")
        );
    }

    /// A tree with a compile command for every source has no use for the
    /// settings, and none for what is wrong with them.
    #[test]
    fn settings_with_nothing_to_say_are_not_spoken_of() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/settings.json",
            r#"{"C_Cpp.default.includePath": ["gone"], "C_Cpp.default.defines": ["D"]}"#,
        );
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [{"type": "shell", "command": "gcc gone.c"}]}"#,
        );
        write(root, "a.c", "");
        assert_eq!(import_on(Platform::Linux, root).notes.len(), 2);
        let row = json!([{"directory": root, "file": "a.c", "arguments": ["cc", "-c", "a.c"]}]);
        write(root, "build/compile_commands.json", &row.to_string());
        let import = import_on(Platform::Linux, root);
        assert!(import.entries.is_empty(), "{:?}", import.read());
        assert!(import.notes.is_empty(), "{:?}", import.notes);
    }

    #[test]
    fn a_tree_without_settings_has_nothing_to_import() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), "a.c", "");
        write(temp.path(), ".vscode/extensions.json", "{}");
        let import = import_on(Platform::Linux, temp.path());
        assert!(import.entries.is_empty() && import.notes.is_empty());
    }
}
