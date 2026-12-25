// SPDX-License-Identifier: Apache-2.0

//! The compile settings of a project that is built from VS Code.
//!
//! Such a project may have no build description but the editor's: the C/C++
//! extension's settings give the include directories, macros and language
//! standard of its sources. This module reads them, runs nothing, and writes a
//! compile database for the sources of the workspace, which discovery and the
//! harness builds read as they read a build's own.
//!
//! The files belong to the scanned tree and are not trusted: their size, and
//! the number of files and directories they lead to, are bounded; no file out
//! of the tree is read but headers in include directories they name; and what
//! they give the compiler passes the filter of any compile database.

mod headers;
mod properties;
mod tree;
mod variables;
mod workspace;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use harness_gen::build_safety::make_path;
use serde_json::Value;

use self::headers::HeaderSearch;
use self::properties::Properties;
use self::tree::Tree;
use crate::auto::build_probe::{write_imported_entries, ImportedEntry};
use crate::auto::msbuild_import::{normalize_lexically, ImportedSource};
use crate::generate_harness::{
    compile_database_commands, is_c_family_header, is_c_or_cpp_translation_unit,
};

/// How many sources and headers one import lists.
const MAX_SOURCES: usize = 50_000;
/// How many bytes the arguments of one import's entries may take together.
const MAX_TEXT: usize = if cfg!(test) { 1 << 20 } else { 1 << 28 };
/// How many notes a report shows.
const SHOWN_NOTES: usize = 8;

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
    /// Where the entries come from, a line each.
    read: Vec<String>,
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
    for note in import.notes.iter().take(SHOWN_NOTES) {
        bhfeprintln!("bhf auto: {note}");
    }
    if import.notes.len() > SHOWN_NOTES {
        bhfeprintln!(
            "bhf auto: {} more note(s) like these on the VS Code settings",
            import.notes.len() - SHOWN_NOTES
        );
    }
    if import.entries.is_empty() {
        return Ok(false);
    }
    write_imported_entries(db, &import.entries)
        .with_context(|| format!("write compile database {}", db.display()))?;
    for line in &import.read {
        bhfeprintln!("bhf auto: read {line}");
    }
    Ok(true)
}

fn read(host: &Host, tree: &Tree, requested: Option<&str>) -> anyhow::Result<Import> {
    let mut import = Import::default();
    let (folders, notes) = workspace::folders(tree);
    import.notes = notes;
    let names: Vec<(String, PathBuf)> = folders
        .iter()
        .map(|folder| (folder.name.clone(), folder.root.clone()))
        .collect();
    let mut described = Vec::new();
    for folder in &folders {
        let properties = Properties::read(host, tree, folder, &names, requested, &mut import.notes);
        described.extend(properties.map(|properties| (folder.root.as_path(), properties)));
    }
    if let Some(requested) = requested {
        let known: BTreeSet<&str> = described
            .iter()
            .flat_map(|(_, properties)| &properties.configurations)
            .map(String::as_str)
            .collect();
        if !known.contains(requested) {
            let known = match known.is_empty() {
                true => "none".to_owned(),
                false => listed(known.into_iter()),
            };
            anyhow::bail!(
                "--vscode-config {requested}: no .vscode/c_cpp_properties.json here has a \
                 configuration of this name (found: {known})"
            );
        }
    }
    let sources = sources_by_folder(tree, &described, &mut import.notes);
    for ((root, properties), sources) in described.iter().zip(sources) {
        import.add_folder(host, tree, root, properties, &sources);
    }
    if import.left_out > 0 {
        import.notes.push(format!(
            "the VS Code settings give each source so many flags that they are not applied to {} \
             of them",
            import.left_out
        ));
    }
    if tree.is_exhausted() {
        import.notes.push(
            "the VS Code settings lead to more files than are searched; some include \
             directories may be missing"
                .to_owned(),
        );
    }
    Ok(import)
}

/// The C and C++ sources and headers of the tree, each with the nearest folder
/// around it that has settings.
fn sources_by_folder(
    tree: &Tree,
    folders: &[(&Path, Properties)],
    notes: &mut Vec<String>,
) -> Vec<Vec<PathBuf>> {
    let mut sources = vec![Vec::new(); folders.len()];
    if folders.is_empty() {
        return sources;
    }
    let by_root: HashMap<&Path, usize> = folders
        .iter()
        .enumerate()
        .map(|(index, (root, _))| (*root, index))
        .collect();
    let mut left_out = 0;
    let mut left = MAX_SOURCES;
    tree.walk(tree.root(), &mut |path, is_dir| {
        if is_dir || !(is_c_or_cpp_translation_unit(path) || is_c_family_header(path)) {
            return;
        }
        let folder = path.ancestors().find_map(|dir| by_root.get(dir));
        let Some(folder) = folder.filter(|_| tree.holds(path)) else {
            return;
        };
        if left == 0 {
            left_out += 1;
            return;
        }
        left -= 1;
        sources[*folder].push(normalize_lexically(path));
    });
    if left_out > 0 {
        notes.push(format!(
            "the VS Code workspace has more than {MAX_SOURCES} C and C++ files; its settings \
             are not applied to {left_out} of them"
        ));
    }
    sources
}

impl Import {
    /// Add the entries of the `sources` of the folder at `root`.
    fn add_folder(
        &mut self,
        host: &Host,
        tree: &Tree,
        root: &Path,
        properties: &Properties,
        sources: &[PathBuf],
    ) {
        let covered = self.add_databases(tree, properties, sources);
        let mut search = HeaderSearch::new(
            host,
            tree,
            &properties.include_dirs,
            &properties.recursive_dirs,
        );
        let mut forced_includes = Vec::new();
        for name in &properties.forced_includes {
            match search.find(name, root) {
                Some(path) => forced_includes.push(path),
                None => self.notes.push(format!(
                    "{}: forcedInclude names {name}, which is not here",
                    properties.origin
                )),
            }
        }
        let before = self.entries.len();
        let (headers, units): (Vec<&PathBuf>, Vec<&PathBuf>) = sources
            .iter()
            .partition(|source| is_c_family_header(source));
        for source in units.into_iter().chain(headers) {
            if self.text >= MAX_TEXT {
                self.left_out += 1;
                continue;
            }
            // A header that a source includes is built as that source is.
            if is_c_family_header(source) && search.has_reached(source) {
                continue;
            }
            let needed = search.needed_by(source, &forced_includes);
            if covered.contains(source) {
                continue;
            }
            let mut extra_flags = Vec::new();
            for (option, dirs) in [("-iquote", needed.quoted), ("-idirafter", needed.angled)] {
                for dir in dirs {
                    extra_flags.extend([option.to_owned(), make_path(&dir)]);
                }
            }
            extra_flags.extend(properties.compiler_args.iter().cloned());
            let source = ImportedSource {
                file: source.clone(),
                directory: root.to_path_buf(),
                include_dirs: properties.include_dirs.clone(),
                defines: properties.defines.clone(),
                forced_includes: forced_includes.clone(),
                standard: properties.standard_for(source).cloned(),
                extra_flags,
                ..ImportedSource::default()
            };
            self.push(ImportedEntry::of_source(&source, Vec::new()));
        }
        self.count(before, &properties.origin);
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
            let before = self.entries.len();
            match compile_database_commands(path) {
                Ok(commands) => {
                    for (directory, file, arguments) in commands {
                        let file = normalize_lexically(&file);
                        if sources.contains(&file) && covered.insert(file.clone()) {
                            self.push(ImportedEntry::of_command(directory, file, arguments));
                        }
                    }
                }
                Err(error) => self
                    .notes
                    .push(format!("{}: not read: {error:#}", tree.display(path))),
            }
            let origin = format!("{}, named by {}", tree.display(path), properties.origin);
            self.count(before, &origin);
        }
        covered
    }

    fn push(&mut self, entry: ImportedEntry) {
        self.text += entry.size();
        if self.text < MAX_TEXT {
            self.entries.push(entry);
        } else {
            self.left_out += 1;
        }
    }

    /// Say where the entries added since there were `before` come from.
    fn count(&mut self, before: usize, origin: &str) {
        let count = self.entries.len() - before;
        if count > 0 {
            let plural = if count == 1 { "y" } else { "ies" };
            self.read
                .push(format!("{count} entr{plural} from {origin}"));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn import(root: &Path, requested: Option<&str>) -> anyhow::Result<Import> {
        let host = Host {
            platform: Platform::Linux,
            env: &|_| None,
        };
        read(&host, &Tree::new(root, &root.join("work")), requested)
    }

    /// The arguments of the entry for `file`, with `root` written `ROOT`.
    fn arguments(root: &Path, import: &Import, file: &str) -> Option<String> {
        let root = normalize_lexically(root);
        let entry = import
            .entries
            .iter()
            .find(|entry| entry.file() == root.join(file))?;
        let root = make_path(&root);
        Some(entry.arguments().join(" ").replace(&root, "ROOT"))
    }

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
        let import = import(root, None).unwrap();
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
        assert_eq!(import.entries.len(), 2);
        let from = Path::new(".vscode").join("c_cpp_properties.json");
        assert_eq!(
            import.read,
            [format!(
                "2 entries from {} (configuration Linux)",
                from.display()
            )]
        );
    }

    /// The settings hold for headers too. One that a source includes is built
    /// with the entry of the source.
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
        let import = import(root, None).unwrap();
        let files = import.entries.iter().map(|entry| entry.file());
        let files: Vec<_> = files.filter_map(|file| file.file_name()).collect();
        assert_eq!(files, ["a.c", "b.c", "lib.hpp"]);
        assert_eq!(
            arguments(root, &import, "only/lib.hpp").as_deref(),
            Some("clang -DD -std=c++20 -idirafter ROOT/only/inc -c ROOT/only/lib.hpp")
        );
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
        let import = import(root, None).unwrap();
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
        let import = import(root, None).unwrap();
        let defines = |file: &str| arguments(root, &import, file).unwrap();
        assert!(defines("lib/src/a.c").contains("-DINNER"));
        assert!(defines("app/b.c").contains("-DOUTER"));
        assert_eq!(import.read.len(), 2);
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
        let import = import(root, None).unwrap();
        assert_eq!(
            arguments(root, &import, "a.c").as_deref(),
            Some("cc -DREAL=1 2 -c a.c")
        );
        assert!(arguments(root, &import, "b.c")
            .unwrap()
            .contains("-DFALLBACK"));
        assert_eq!(import.entries.len(), 2);
        assert!(import.notes[0].contains("other.json"), "{:?}", import.notes);
        assert!(import.read[0].contains("named by"), "{:?}", import.read);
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
        let chosen = import(root, Some("arm")).unwrap();
        assert!(arguments(root, &chosen, "a.c").unwrap().contains("-DA"));
        let error = import(root, Some("Arm")).err().unwrap().to_string();
        assert!(error.contains("found: Linux, arm"), "{error}");
    }

    #[test]
    fn a_tree_without_settings_has_nothing_to_import() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), "a.c", "");
        write(temp.path(), ".vscode/extensions.json", "{}");
        let import = import(temp.path(), None).unwrap();
        assert!(import.entries.is_empty() && import.notes.is_empty());
    }
}
