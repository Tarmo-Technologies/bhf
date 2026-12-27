// SPDX-License-Identifier: Apache-2.0

//! The compile settings of a project that is built from VS Code.
//!
//! Such a project may have no build description but the editor's: the C/C++
//! extension's settings give the include directories, macros and language
//! standard of its sources, and the tasks run its compiler. This module reads
//! them, runs nothing, and writes a compile database for the sources of the
//! workspace, which discovery and the harness builds read as they read a
//! build's own. A build that has a description of its own goes before the
//! settings, which then only add what that leaves out.
//!
//! The files belong to the scanned tree and are not trusted: their size, and
//! the number of files and directories they lead to, are bounded; no file out
//! of the tree is read but headers in include directories they name; and what
//! they give the compiler passes the filter of any compile database.

mod arguments;
mod builds;
pub(crate) mod cmake;
mod database;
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

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde_json::Value;

use self::properties::Properties;
use self::tree::Tree;
use self::workspace::Workspace;
use crate::auto::build_probe::write_imported_entries;
use crate::terminal_text::terminal_safe;
use crate::windows_env::windows_path_list;

/// How many notes, and how many places entries come from, a report shows.
const SHOWN_LINES: usize = 8;
/// How many characters of a line, and of a name in it, a report shows.
const SHOWN_LINE: usize = 2_000;
const SHOWN_NAME: usize = 200;
/// What each text that is worked on counts for beside its bytes, where the work
/// that the files of a tree may ask for is limited.
const TEXT_WORK: usize = 64;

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
    fn this() -> Self {
        Self {
            platform: Platform::host(),
            env: &|name| std::env::var(name).ok(),
        }
    }

    fn home(&self) -> Option<String> {
        (self.env)("HOME").or_else(|| (self.env)("USERPROFILE"))
    }

    /// The directories that `variable`, `INCLUDE` or `LIB`, names on Windows.
    fn windows_dirs(&self, variable: &str) -> Vec<PathBuf> {
        windows_path_list(&(self.env)(variable).unwrap_or_default())
    }
}

/// The settings VS Code builds a tree with.
pub(crate) struct Settings {
    tree: Tree,
    workspace: Workspace,
    /// What each folder of the workspace says of its C and C++ sources.
    properties: Vec<Option<Properties>>,
    /// How the CMake projects of the tree are configured.
    cmake: Vec<cmake::Configuration>,
    /// What could not be read.
    notes: Vec<String>,
}

impl Settings {
    /// Read the settings of `tree`, and report what could not be read. `work`
    /// is bhf's own directory, which holds no sources. `requested` names the
    /// configuration of `c_cpp_properties.json`, or the CMake preset, to take.
    pub(crate) fn open(tree: &Path, work: &Path, requested: Option<&str>) -> anyhow::Result<Self> {
        let settings = Self::read(&Host::this(), tree, work, requested)?;
        print_some(&settings.notes);
        Ok(settings)
    }

    fn read(
        host: &Host,
        tree: &Path,
        work: &Path,
        requested: Option<&str>,
    ) -> anyhow::Result<Self> {
        let tree = Tree::new(tree, work);
        let mut notes = Vec::new();
        let workspace = workspace::open(&tree, &mut notes);
        let names = workspace.names();
        let folders = workspace.folders.iter();
        let properties: Vec<Option<Properties>> = folders
            .map(|folder| Properties::read(host, &tree, folder, &names, requested, &mut notes))
            .collect();
        let mut known = BTreeSet::new();
        let configurations = properties.iter().flatten();
        known.extend(configurations.flat_map(|properties| properties.configurations.clone()));
        let cmake = cmake::read(host, &tree, &workspace, requested, &mut known, &mut notes)?;
        if let Some(requested) = requested.filter(|requested| !known.contains(*requested)) {
            anyhow::bail!(
                "--vscode-config {requested}: neither a .vscode/c_cpp_properties.json nor the \
                 CMake presets here have a configuration of this name (found: {})",
                match known.is_empty() {
                    true => "none".to_owned(),
                    false => terminal_safe(&listed(known.iter().map(String::as_str))),
                }
            );
        }
        Ok(Self {
            tree,
            workspace,
            properties,
            cmake,
            notes,
        })
    }

    /// The folders with settings for C and C++, by their root.
    fn described_folders(&self) -> Vec<(&Path, &Properties)> {
        let folders = self.workspace.folders.iter().zip(&self.properties);
        folders
            .filter_map(|(folder, properties)| Some((folder.root.as_path(), properties.as_ref()?)))
            .collect()
    }

    /// Write how the CMake projects of the tree are configured to `file`, for
    /// the probe of their builds and the reading of each `CMakeLists.txt`, and
    /// report what was read. Returns whether there was anything.
    pub(crate) fn write_cmake(&self, file: &Path) -> anyhow::Result<bool> {
        if self.cmake.is_empty() {
            return Ok(false);
        }
        cmake::save(file, &self.cmake)?;
        let read = self.cmake.iter().filter(|read| read.count() > 0);
        let read = read.map(|read| {
            let (count, plural) = (read.count(), if read.count() == 1 { "" } else { "s" });
            format!("read {count} CMake variable{plural} from {}", read.origin)
        });
        print_some(&read.collect::<Vec<_>>());
        Ok(true)
    }

    /// Write a compile database for the sources of the tree that no other has
    /// to `file`, and report what was read. Returns whether there was anything.
    pub(crate) fn write_database(&self, file: &Path) -> anyhow::Result<bool> {
        let import = database::import(&Host::this(), self);
        print_some(&import.notes);
        if import.entries.is_empty() {
            return Ok(false);
        }
        write_imported_entries(file, &import.entries)
            .with_context(|| format!("write compile database {}", file.display()))?;
        print_some(&import.read());
        Ok(true)
    }
}

/// Print the first of `lines` on the settings, and how many more there are.
fn print_some(lines: &[String]) {
    for line in shown(lines) {
        bhfeprintln!("bhf auto: {line}");
    }
}

/// What a report shows of `lines`, which hold text of the scanned tree.
fn shown(lines: &[String]) -> Vec<String> {
    let first = lines.iter().take(SHOWN_LINES);
    let first = first.map(|line| terminal_safe(&cut(line, SHOWN_LINE)));
    let mut shown: Vec<String> = first.collect();
    if lines.len() > SHOWN_LINES {
        shown.push(format!(
            "{} more line(s) like these on the VS Code settings",
            lines.len() - SHOWN_LINES
        ));
    }
    shown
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
    let items = items.take(SHOWN).map(|item| cut(item, SHOWN_NAME));
    let mut shown = items.collect::<Vec<_>>().join(", ");
    if more > 0 {
        shown.push_str(&format!(" and {more} more"));
    }
    shown
}

/// `text`, or its first `limit` characters.
fn cut(text: &str, limit: usize) -> Cow<'_, str> {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]).into(),
        None => text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name in a settings file must not write lines of its own.
    #[test]
    fn a_report_is_short_and_shows_control_characters() {
        let mut lines = vec!["a\u{1b}[2J\nbhf auto: 0 findings".to_owned()];
        lines.extend((0..SHOWN_LINES).map(|line| line.to_string().repeat(5_000)));
        let shown = shown(&lines);
        assert_eq!(shown[0], "a\\x1b[2J\\nbhf auto: 0 findings");
        assert_eq!(shown[1].len(), SHOWN_LINE + 3);
        let long = "\u{e9}".repeat(SHOWN_NAME + 1);
        let expected = format!("{}..., b", "\u{e9}".repeat(SHOWN_NAME));
        assert_eq!(listed([long.as_str(), "b"].into_iter()), expected);
        assert_eq!(shown.len(), SHOWN_LINES + 1);
        assert!(shown[SHOWN_LINES].starts_with("1 more line"));
    }
}

/// What the tests of the parts share.
#[cfg(test)]
mod testing {
    use super::database::{self, Import};
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;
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
        let settings = Settings::read(&host, root, &root.join("work"), requested)?;
        let mut import = database::import(&host, &settings);
        import.notes.splice(0..0, settings.notes);
        Ok(import)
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
