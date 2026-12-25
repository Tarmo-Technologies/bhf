// SPDX-License-Identifier: Apache-2.0

//! The compile settings of a project that is built from VS Code.
//!
//! Such a project may have no build description but the editor's: the C/C++
//! extension's settings give the include directories, macros and language
//! standard of its sources, and the tasks run its compiler. This module reads
//! them, runs nothing, and writes a compile database for the sources of the
//! workspace, which discovery and the harness builds read as they read a
//! build's own.
//!
//! The files belong to the scanned tree and are not trusted: their size, and
//! the number of files and directories they lead to, are bounded; no file out
//! of the tree is read but headers in include directories they name; and what
//! they give the compiler passes the filter of any compile database.

mod arguments;
pub(crate) mod cmake;
mod flags;
mod headers;
mod libraries;
mod presets;
mod properties;
mod shell;
mod tasks;
mod tree;
mod variables;
mod workspace;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde_json::Value;

use self::flags::FolderFlags;
use self::headers::HeaderSearch;
use self::libraries::Libraries;
use self::properties::Properties;
use self::tasks::Commands;
use self::tree::Tree;
use self::workspace::Workspace;
use crate::auto::build_probe::{write_imported_entries, ImportedEntry};
use crate::auto::msbuild_import::normalize_lexically;
use crate::generate_harness::{compile_database_commands, is_c_family_header};

/// How many bytes the arguments of one import's entries may take together.
const MAX_TEXT: usize = if cfg!(test) { 1 << 20 } else { 1 << 28 };
/// How many notes, and how many places entries come from, a report shows.
const SHOWN_LINES: usize = 8;

/// A system the files make a difference for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    Windows,
    Linux,
    Mac,
}

impl Platform {
    fn host() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Mac
        } else {
            Self::Linux
        }
    }

    /// The name of the system's configuration in `c_cpp_properties.json`.
    fn configuration_name(self) -> &'static str {
        match self {
            Self::Windows => "Win32",
            Self::Linux => "Linux",
            Self::Mac => "Mac",
        }
    }

    /// How the system's IntelliSense modes start.
    fn mode_prefix(self) -> &'static str {
        match self {
            Self::Windows => "windows-",
            Self::Linux => "linux-",
            Self::Mac => "macos-",
        }
    }

    /// The properties of a task that hold on this system only.
    fn task_key(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Mac => "osx",
        }
    }

    /// `${/}`.
    fn path_separator(self) -> &'static str {
        match self {
            Self::Windows => "\\",
            _ => "/",
        }
    }

    /// What separates the paths of a list.
    fn list_separator(self) -> &'static str {
        match self {
            Self::Windows => ";",
            _ => ":",
        }
    }
}

/// The system bhf runs on.
struct Host<'a> {
    platform: Platform,
    env: &'a dyn Fn(&str) -> Option<String>,
}

impl Host<'_> {
    fn home(&self) -> Option<String> {
        (self.env)("HOME").or_else(|| (self.env)("USERPROFILE"))
    }
}

/// What the settings of a tree say.
#[derive(Default)]
struct Import {
    entries: Vec<ImportedEntry>,
    /// How many entries come from where.
    origins: BTreeMap<String, usize>,
    /// What could not be used.
    notes: Vec<String>,
    /// How many bytes the entries take.
    text: usize,
    /// How many sources have no entry because the others take [`MAX_TEXT`].
    left_out: usize,
}

/// Read the VS Code settings in `tree` into a compile database at `db`, and
/// report what was read. `configuration` names the configuration of
/// `c_cpp_properties.json` to take. Returns whether there was anything to
/// import; `work` is bhf's own directory, which holds no sources.
pub(crate) fn import_workspace(
    tree: &Path,
    work: &Path,
    db: &Path,
    configuration: Option<&str>,
) -> anyhow::Result<bool> {
    let host = Host {
        platform: Platform::host(),
        env: &|name| std::env::var(name).ok(),
    };
    let import = read(&host, &Tree::new(tree, work), configuration)?;
    print_some(&import.notes);
    if import.entries.is_empty() {
        return Ok(false);
    }
    write_imported_entries(db, &import.entries)
        .with_context(|| format!("write compile database {}", db.display()))?;
    print_some(&import.read());
    Ok(true)
}

/// Read how the CMake projects in `tree` are configured into `file`, for the
/// probe of their builds and the reading of each `CMakeLists.txt`, and report
/// what was read. `preset` names the configure preset to take. Returns whether
/// there was anything.
pub(crate) fn import_cmake(
    tree: &Path,
    work: &Path,
    file: &Path,
    preset: Option<&str>,
) -> anyhow::Result<bool> {
    let host = Host {
        platform: Platform::host(),
        env: &|name| std::env::var(name).ok(),
    };
    let tree = Tree::new(tree, work);
    let workspace = workspace::open(&tree, &mut Vec::new());
    let mut notes = Vec::new();
    let configurations = cmake::read(&host, &tree, &workspace, preset, &mut notes)?;
    print_some(&notes);
    if configurations.is_empty() {
        return Ok(false);
    }
    cmake::save(file, &configurations)?;
    let read = configurations.iter().filter(|read| read.count() > 0);
    let read = read.map(|read| {
        let (count, plural) = (read.count(), if read.count() == 1 { "" } else { "s" });
        format!("read {count} CMake variable{plural} from {}", read.origin)
    });
    print_some(&read.collect::<Vec<_>>());
    Ok(true)
}

/// Print the first of `lines` on the settings, and how many more there are.
fn print_some(lines: &[String]) {
    for line in lines.iter().take(SHOWN_LINES) {
        bhfeprintln!("bhf auto: {line}");
    }
    if lines.len() > SHOWN_LINES {
        bhfeprintln!(
            "bhf auto: {} more line(s) like these on the VS Code settings",
            lines.len() - SHOWN_LINES
        );
    }
}

fn read(host: &Host, tree: &Tree, requested: Option<&str>) -> anyhow::Result<Import> {
    let mut import = Import::default();
    let workspace = workspace::open(tree, &mut import.notes);
    let names = workspace.names();
    let mut described = Vec::new();
    for folder in &workspace.folders {
        let properties = Properties::read(host, tree, folder, &names, requested, &mut import.notes);
        described.extend(properties.map(|properties| (folder.root.as_path(), properties)));
    }
    if let Some(requested) = requested {
        check_configuration(&described, requested)?;
    }
    let mut commands = Commands::read(
        host,
        tree,
        &workspace.folders,
        &names,
        &workspace.sources,
        &mut import.notes,
    );
    let mut libraries = Libraries::new(host);
    let sources = sources_by_folder(tree, &workspace, &described);
    for ((root, properties), sources) in described.iter().zip(sources) {
        let folder = (*root, properties);
        import.add_folder(host, tree, folder, &sources, &mut commands, &mut libraries);
    }
    for (source, command) in commands.rest() {
        let flags = command.flags_for(&source);
        let linked = libraries.linked(&command.libraries);
        import.push(&command.origin, &command.directory, &source, flags, linked);
    }
    libraries.report(&mut import.notes);
    import.note_limits(tree, &workspace);
    Ok(import)
}

/// Fail when no folder has the configuration that was asked for.
fn check_configuration(folders: &[(&Path, Properties)], requested: &str) -> anyhow::Result<()> {
    let known: BTreeSet<&str> = folders
        .iter()
        .flat_map(|(_, properties)| &properties.configurations)
        .map(String::as_str)
        .collect();
    if known.contains(requested) {
        return Ok(());
    }
    let known = match known.is_empty() {
        true => "none".to_owned(),
        false => listed(known.into_iter()),
    };
    anyhow::bail!(
        "--vscode-config {requested}: no .vscode/c_cpp_properties.json here has a configuration \
         of this name (found: {known})"
    );
}

/// The sources of the workspace, each with the nearest folder around it that
/// has settings.
fn sources_by_folder(
    tree: &Tree,
    workspace: &Workspace,
    folders: &[(&Path, Properties)],
) -> Vec<Vec<PathBuf>> {
    let mut sources = vec![Vec::new(); folders.len()];
    let by_root: HashMap<&Path, usize> = folders
        .iter()
        .enumerate()
        .map(|(index, (root, _))| (*root, index))
        .collect();
    for source in &workspace.sources {
        let folder = source.ancestors().find_map(|dir| by_root.get(dir));
        if let Some(folder) = folder.filter(|_| tree.holds(source)) {
            sources[*folder].push(source.clone());
        }
    }
    sources
}

impl Import {
    /// Add the entries of the `sources` of a folder with settings, given by its
    /// root and what they say.
    fn add_folder(
        &mut self,
        host: &Host,
        tree: &Tree,
        (root, properties): (&Path, &Properties),
        sources: &[PathBuf],
        commands: &mut Commands,
        libraries: &mut Libraries,
    ) {
        let covered = self.add_databases(tree, properties, sources);
        let mut search = HeaderSearch::new(
            host,
            tree,
            &properties.include_dirs,
            &properties.recursive_dirs,
        );
        let folder = FolderFlags {
            properties,
            forced_includes: self.forced_includes(root, properties, &mut search),
        };
        let (headers, units): (Vec<&PathBuf>, Vec<&PathBuf>) = sources
            .iter()
            .partition(|source| is_c_family_header(source));
        for source in units.into_iter().chain(headers) {
            let command = commands.take(source);
            // A header that a source includes is built as that source is.
            if is_c_family_header(source) && search.is_included(source) {
                continue;
            }
            if self.is_full() {
                self.left_out += 1;
                continue;
            }
            let needed = search.needed_by(source, &folder.forced_includes);
            if covered.contains(source) {
                continue;
            }
            match command {
                Some(command) => {
                    let origin = format!("{} and {}", command.origin, properties.origin);
                    let flags = folder.after(&command, source, &needed);
                    let linked = libraries.linked(&command.libraries);
                    self.push(&origin, &command.directory, source, flags, linked);
                }
                None => {
                    let flags = folder.alone(source, &needed);
                    self.push(&properties.origin, root, source, flags, Vec::new());
                }
            }
        }
    }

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

    /// Add the entry of a `source` that is compiled in `directory` with
    /// `flags`.
    fn push(
        &mut self,
        origin: &str,
        directory: &Path,
        source: &Path,
        flags: Vec<String>,
        libraries: Vec<String>,
    ) {
        let mut arguments = vec!["clang".to_owned()];
        arguments.extend(flags);
        arguments.extend(["-c".to_owned(), source.display().to_string()]);
        let (directory, source) = (directory.to_path_buf(), source.to_path_buf());
        let entry = ImportedEntry::new(directory, source, arguments, libraries);
        self.add(origin, entry);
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
    fn note_limits(&mut self, tree: &Tree, workspace: &Workspace) {
        if self.entries.is_empty() && self.left_out == 0 {
            return;
        }
        if workspace.left_out > 0 {
            self.notes.push(format!(
                "the VS Code workspace has too many C and C++ files; its settings are not \
                 applied to {} of them",
                workspace.left_out
            ));
        }
        if self.left_out > 0 {
            self.notes.push(format!(
                "the VS Code settings give each source so many flags that they are not applied \
                 to {} of them",
                self.left_out
            ));
        }
        if tree.is_exhausted() {
            self.notes.push(
                "the VS Code settings lead to more files than are searched; some include \
                 directories may be missing"
                    .to_owned(),
            );
        }
    }

    /// Where the entries come from, a line each.
    fn read(&self) -> Vec<String> {
        let origins = self.origins.iter();
        origins
            .map(|(origin, count)| {
                let plural = if *count == 1 { "y" } else { "ies" };
                format!("read {count} entr{plural} from {origin}")
            })
            .collect()
    }
}

/// The texts of `value`: itself, or the texts of a list.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// The first of `items`, and how many more there are.
fn listed<'a>(items: impl ExactSizeIterator<Item = &'a str>) -> String {
    const SHOWN: usize = 4;
    let more = items.len().saturating_sub(SHOWN);
    let mut shown = items.take(SHOWN).collect::<Vec<_>>().join(", ");
    if more > 0 {
        shown.push_str(&format!(" and {more} more"));
    }
    shown
}

/// What the tests of the parts share.
#[cfg(test)]
mod testing {
    use super::*;
    use harness_gen::build_safety::make_path;

    pub(super) fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub(super) fn import_on(platform: Platform, root: &Path) -> Import {
        import_with(platform, root, None).unwrap()
    }

    /// The import with the configuration `requested`.
    pub(super) fn import_with(
        platform: Platform,
        root: &Path,
        requested: Option<&str>,
    ) -> anyhow::Result<Import> {
        let host = Host {
            platform,
            env: &|_| None,
        };
        read(&host, &Tree::new(root, &root.join("work")), requested)
    }

    /// The arguments of the entry for `file`, with `root` written `ROOT`.
    pub(super) fn arguments(root: &Path, import: &Import, file: &str) -> Option<String> {
        let root = normalize_lexically(root);
        let entry = import
            .entries
            .iter()
            .find(|entry| entry.file() == root.join(file))?;
        let root = make_path(&root);
        Some(entry.arguments().join(" ").replace(&root, "ROOT"))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{arguments, import_on, import_with, write};
    use super::*;
    use crate::generate_harness::compile_database_flags_in;
    use harness_gen::build_safety::make_path;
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
                "cppStandard": "c++17",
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
                "clang -IROOT/api -DMODE=2 -include ROOT/api/force.h -std=c++17 \
                 -iquote ROOT/vendor/base -funsigned-char -c ROOT/src/b.cpp"
            )
        );
        // The sources, and the headers that none of them includes itself.
        assert_eq!(
            import.read(),
            ["read 5 entries from .vscode/c_cpp_properties.json (configuration Linux)"]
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
            r#"{"C_Cpp.default.defines": ["D"], "C_Cpp.default.cppStandard": "c++20"}"#,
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
            Some("clang -DD -std=c++20 -idirafter ROOT/only/inc -c ROOT/only/lib.hpp")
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
            r#"{"C_Cpp.default.defines": ["FROM_SETTINGS"],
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
                r#"[{{"directory": "{directory}", "file": "a.c", "command": "cc -DREAL='1 2' -c a.c",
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
        let import = |name| import_with(Platform::Linux, root, Some(name));
        let chosen = import("arm").unwrap();
        assert!(arguments(root, &chosen, "a.c").unwrap().contains("-DA"));
        let error = import("Arm").err().unwrap().to_string();
        assert!(error.contains("found: Linux, arm"), "{error}");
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
