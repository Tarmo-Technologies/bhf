// SPDX-License-Identifier: Apache-2.0

//! The folders VS Code would open in a tree, and the settings of each.
//!
//! A folder is a directory with a `.vscode` directory, or one that a
//! `*.code-workspace` file lists. The settings of the workspace file apply to
//! all of its folders; a folder's own `.vscode/settings.json` overrides them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde_json::{Map, Value};

use super::presets::is_presets_file;
use super::tree::Tree;
use crate::auto::jsonc;
use crate::auto::msbuild_import::{normalize_lexically, resolve_path};
use crate::generate_harness::{is_c_family_header, is_c_or_cpp_translation_unit};

/// How many folders, and how many workspace files, one tree may have.
const MAX_FOLDERS: usize = 200;
/// How many sources and headers one import lists.
const MAX_SOURCES: usize = 50_000;

/// What VS Code would open in a tree.
pub(super) struct Workspace {
    /// By path.
    pub folders: Vec<Folder>,
    /// The C and C++ sources and headers of the tree.
    pub sources: Vec<PathBuf>,
    /// How many more there are than one import lists.
    pub left_out: usize,
    /// The directories with presets for a CMake project.
    pub preset_dirs: BTreeSet<PathBuf>,
}

impl Workspace {
    /// The name and the directory of each folder.
    pub(super) fn names(&self) -> Vec<(String, PathBuf)> {
        let folders = self.folders.iter();
        folders
            .map(|folder| (folder.name.clone(), folder.root.clone()))
            .collect()
    }
}

/// One folder of the workspace.
#[derive(Debug, Default)]
pub(super) struct Folder {
    pub root: PathBuf,
    /// The name `${workspaceFolder:NAME}` calls it by.
    pub name: String,
    pub settings: FolderSettings,
    /// The files `settings` came from.
    pub settings_files: Vec<PathBuf>,
}

/// The settings of a folder, which go before those of the workspace.
#[derive(Debug, Default)]
pub(super) struct FolderSettings {
    own: Map<String, Value>,
    /// One copy for all folders.
    workspace: Rc<Map<String, Value>>,
}

impl FolderSettings {
    pub(super) fn get(&self, key: &str) -> Option<&Value> {
        self.own.get(key).or_else(|| self.workspace.get(key))
    }

    /// The entries of the setting `key`, an object: those of the folder, and
    /// those of the workspace that they do not replace.
    pub(super) fn entries(&self, key: &str) -> impl Iterator<Item = (&String, &Value)> {
        let own = self.own.get(key);
        let is_merged = own.is_none_or(Value::is_object);
        let own = own.and_then(Value::as_object);
        let workspace = self.workspace.get(key).filter(|_| is_merged);
        let workspace = workspace.and_then(Value::as_object).into_iter().flatten();
        let is_replaced = move |name: &String| own.is_some_and(|own| own.contains_key(name));
        let others = workspace.filter(move |(name, _)| !is_replaced(name));
        own.into_iter().flatten().chain(others)
    }
}

#[cfg(test)]
impl From<Value> for FolderSettings {
    /// The settings a folder has of its own.
    fn from(settings: Value) -> Self {
        Self {
            own: settings.as_object().unwrap().clone(),
            workspace: Rc::default(),
        }
    }
}

/// The workspace in `tree`, with a note on each file that could not be used.
pub(super) fn open(tree: &Tree, notes: &mut Vec<String>) -> Workspace {
    let mut opened = Vec::new();
    let mut workspace_files = Vec::new();
    let mut sources = Vec::new();
    let mut left_out = 0;
    let mut preset_dirs = BTreeSet::new();
    tree.walk(tree.root(), &mut |path, is_dir| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if is_dir && name == ".vscode" {
            opened.extend(path.parent().map(Path::to_path_buf));
        } else if !is_dir && name.ends_with(".code-workspace") {
            workspace_files.push(path.to_path_buf());
        } else if !is_dir && is_presets_file(&name) {
            preset_dirs.extend(path.parent().map(Path::to_path_buf));
        } else if !is_dir && (is_c_or_cpp_translation_unit(path) || is_c_family_header(path)) {
            if sources.len() < MAX_SOURCES {
                sources.push(normalize_lexically(path));
            } else {
                left_out += 1;
            }
        }
    });
    let mut folders = BTreeMap::new();
    for file in workspace_files.iter().take(MAX_FOLDERS) {
        add_workspace_file(tree, file, &mut folders, notes);
    }
    for root in opened {
        folders
            .entry(root.clone())
            .or_insert_with(|| Folder::at(root, None));
    }
    if folders.len() > MAX_FOLDERS {
        notes.push(format!(
            "{} folders have VS Code settings; the first {MAX_FOLDERS} are read",
            folders.len()
        ));
    }
    let folders = folders
        .into_values()
        .take(MAX_FOLDERS)
        .map(|folder| folder.with_own_settings(tree, notes))
        .collect();
    Workspace {
        folders,
        sources,
        left_out,
        preset_dirs,
    }
}

/// Add the folders the workspace `file` lists. A folder that an earlier file
/// lists too keeps the settings of that one.
fn add_workspace_file(
    tree: &Tree,
    file: &Path,
    folders: &mut BTreeMap<PathBuf, Folder>,
    notes: &mut Vec<String>,
) {
    let Some(workspace) = read(tree, file, |text| text.contains("folders"), notes) else {
        return;
    };
    let base = file.parent().unwrap_or(tree.root());
    let settings = workspace.get("settings").and_then(Value::as_object);
    let settings = settings.cloned().map(Rc::new);
    let listed = workspace.get("folders").and_then(Value::as_array);
    for entry in listed.into_iter().flatten() {
        // A folder on another machine has a `uri` and no `path`.
        let Some(path) = entry.get("path").and_then(Value::as_str) else {
            continue;
        };
        let root = resolve_path(base, path);
        if !root.is_dir() || !tree.holds(&root) {
            notes.push(format!(
                "{}: folder {path} is not a directory of the scanned tree; not read",
                tree.display(file)
            ));
            continue;
        }
        folders.entry(root.clone()).or_insert_with(|| {
            let mut folder = Folder::at(root, entry.get("name").and_then(Value::as_str));
            if let Some(settings) = &settings {
                folder.settings.workspace = settings.clone();
                folder.settings_files.push(file.to_path_buf());
            }
            folder
        });
    }
}

impl Folder {
    fn at(root: PathBuf, name: Option<&str>) -> Self {
        let name = match name {
            Some(name) => name.to_owned(),
            None => root
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
        };
        Self {
            root,
            name,
            ..Self::default()
        }
    }

    /// The path of `name` in the folder's `.vscode` directory.
    pub(super) fn file(&self, name: &str) -> PathBuf {
        self.root.join(".vscode").join(name)
    }

    fn with_own_settings(mut self, tree: &Tree, notes: &mut Vec<String>) -> Self {
        let file = self.file("settings.json");
        let is_ours = |text: &str| text.contains("C_Cpp.") || text.contains("cmake.");
        if let Some(Value::Object(own)) = read(tree, &file, is_ours, notes) {
            self.settings.own = own;
            self.settings_files.push(file);
        }
        self
    }
}

/// The document in `file`, if it is there. One that is not JSON earns a note
/// when its text `is_ours`: the settings of a tree in another language are not
/// this import's business.
pub(super) fn read(
    tree: &Tree,
    file: &Path,
    is_ours: impl FnOnce(&str) -> bool,
    notes: &mut Vec<String>,
) -> Option<Value> {
    if !file.is_file() {
        return None;
    }
    if !tree.holds(file) {
        notes.push(format!(
            "{}: a link out of the scanned tree; not read",
            tree.display(file)
        ));
        return None;
    }
    let error = match jsonc::read(file) {
        Ok(text) => match jsonc::parse(&text) {
            Ok(document) => return Some(document),
            Err(_) if !is_ours(&text) => return None,
            Err(error) => error,
        },
        Err(error) => error,
    };
    notes.push(format!("{}: not read: {error}", tree.display(file)));
    None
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

    fn summary(tree: &Tree, folders: &[Folder]) -> Vec<(String, String, Option<String>)> {
        folders
            .iter()
            .map(|folder| {
                (
                    tree.display(&folder.root).replace('\\', "/"),
                    folder.name.clone(),
                    folder
                        .settings
                        .get("C_Cpp.default.cStandard")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                )
            })
            .collect()
    }

    #[test]
    fn folders_come_from_workspace_files_and_vscode_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        write(
            &root,
            "all.code-workspace",
            r#"{
                // folders relative to this file
                "folders": [
                    {"path": "app", "name": "The App"},
                    {"path": "libs\\core"},
                    {"path": "../outside"},
                    {"uri": "vscode-remote://box/x"},
                ],
                "settings": {"C_Cpp.default.cStandard": "c11"},
            }"#,
        );
        write(&root, "app/main.c", "");
        write(
            &root,
            "libs/core/.vscode/settings.json",
            r#"{"C_Cpp.default.cStandard": "c99"}"#,
        );
        write(&root, "tools/gen/.vscode/tasks.json", "{}");
        write(temp.path(), "outside/x.c", "");
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let mut notes = Vec::new();
        let folders = open(&tree, &mut notes).folders;
        let row = |path: &str, name: &str, standard: Option<&str>| {
            (
                path.to_owned(),
                name.to_owned(),
                standard.map(str::to_owned),
            )
        };
        assert_eq!(
            summary(&tree, &folders),
            [
                row("app", "The App", Some("c11")),
                row("libs/core", "core", Some("c99")),
                row("tools/gen", "gen", None),
            ]
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("../outside"), "{notes:?}");
        assert_eq!(folders[1].settings_files.len(), 2);
        let [app, core] = [0, 1].map(|folder| &folders[folder].settings.workspace);
        assert!(Rc::ptr_eq(app, core));
    }

    /// A broken file is named when it concerns C and C++, and a link out of
    /// the tree is not read.
    #[test]
    fn unreadable_settings_are_named_when_they_matter() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        write(&root, "a/.vscode/settings.json", "{\"C_Cpp.x\": oops}");
        write(&root, "b/.vscode/settings.json", "{\"python.x\": oops}");
        write(&root, "c/.vscode/keep", "");
        write(&root, "d/.vscode/settings.json", "{\"cmake.x\": oops}");
        write(temp.path(), "settings.json", "{\"C_Cpp.x\": 1}");
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            temp.path().join("settings.json"),
            root.join("c/.vscode/settings.json"),
        )
        .unwrap();
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let mut notes = Vec::new();
        let folders = open(&tree, &mut notes).folders;
        assert_eq!(folders.len(), 4);
        assert!(folders.iter().all(|folder| folder.settings.own.is_empty()));
        assert!(notes[0].contains("line 1 column"), "{notes:?}");
        assert!(notes.last().unwrap().starts_with("d/"), "{notes:?}");
        assert_eq!(notes.len(), if cfg!(unix) { 3 } else { 2 }, "{notes:?}");
    }

    /// What such a file is about is not looked up, as it may be of any size.
    #[test]
    fn a_settings_file_past_the_limit_is_named() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), ".vscode/settings.json", "");
        let file = std::fs::File::options()
            .write(true)
            .open(temp.path().join(".vscode/settings.json"))
            .unwrap();
        file.set_len(5 << 20).unwrap();
        let tree = Tree::new(temp.path(), Path::new("/nowhere"));
        let mut notes = Vec::new();
        assert!(open(&tree, &mut notes).folders[0].settings.own.is_empty());
        let expected = ".vscode/settings.json: not read: larger than";
        assert!(notes.concat().starts_with(expected), "{notes:?}");
    }

    /// The editor merges a setting that is an object, and replaces others.
    #[test]
    fn a_folder_adds_to_the_objects_of_the_workspace_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let all = json!({
            "merged": {"A": "all", "B": "all", "C": "all"}, "list": [1, 2], "off": {"A": 1}, "all": {"A": 1}
        });
        let own =
            json!({"merged": {"B": "own", "C": null}, "list": [3], "off": null, "own": {"A": 2}});
        let workspace = json!({"folders": [{"path": "app"}], "settings": all});
        write(root, "all.code-workspace", &workspace.to_string());
        write(root, "app/.vscode/settings.json", &own.to_string());
        let tree = Tree::new(root, Path::new("/nowhere"));
        let folders = open(&tree, &mut Vec::new()).folders;
        let settings = &folders[0].settings;
        for (key, expected) in [
            (
                "merged",
                vec![("A", json!("all")), ("B", json!("own")), ("C", Value::Null)],
            ),
            ("list", vec![]),
            ("off", vec![]),
            ("all", vec![("A", json!(1))]),
            ("own", vec![("A", json!(2))]),
            ("none", vec![]),
        ] {
            let entries = settings
                .entries(key)
                .map(|(name, value)| (name.as_str(), value.clone()));
            let mut entries: Vec<_> = entries.collect();
            entries.sort_by_key(|(name, _)| *name);
            assert_eq!(entries, expected, "{key}");
        }
        assert_eq!(settings.get("list"), Some(&json!([3])));
        assert_eq!(settings.get("all"), Some(&json!({"A": 1})));
    }
}
