// SPDX-License-Identifier: Apache-2.0

//! `${...}` references in VS Code's files: the variables of the C/C++
//! extension (its `env` block, `${env:NAME}`, a bare `${NAME}`) and the
//! predefined ones of VS Code (`${workspaceFolder}`, `${config:NAME}`).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::slice;

use serde_json::Value;

use super::workspace::FolderSettings;
use super::{Host, TEXT_WORK};
use crate::auto::msbuild_import::slash_text;

/// The longest text one entry may become. A value of the `env` block may name
/// others, so a small file can describe a huge one.
const MAX_TEXT: usize = 64 * 1024;
/// How much work the replacements for one folder may be: [`TEXT_WORK`] for each
/// text that is looked through and each reference in it, and their bytes.
const MAX_WORK: usize = 1 << 22;
/// How deep values may name each other.
const MAX_DEPTH: usize = 16;

/// A text with its references replaced.
pub(super) struct Expanded {
    /// The text, in which a reference with no value stays as it is.
    pub text: String,
    /// The first such reference, or what it needs that has no value.
    pub missing: Option<String>,
}

/// What a reference was found to stand for.
enum Found<'a> {
    /// Its value.
    Text(String),
    /// What a file of the tree gives it, which may hold references.
    Nested(&'a [String]),
}

/// What the references in one folder's files stand for.
pub(super) struct Variables<'a> {
    host: &'a Host<'a>,
    /// The folder the files are for.
    root: PathBuf,
    /// Every folder of the workspace: `${workspaceFolder:NAME}`.
    folders: &'a [(String, PathBuf)],
    /// The settings `${config:NAME}` reads.
    settings: &'a FolderSettings,
    /// Values this module or its caller computed. Final: not expanded again.
    known: BTreeMap<&'static str, String>,
    /// Values the tree's files define, which may hold references themselves.
    defined: BTreeMap<String, Vec<String>>,
    /// The defaults of `${input:ID}`.
    inputs: BTreeMap<String, String>,
    /// What is left of [`MAX_WORK`].
    work_left: Cell<usize>,
    unresolved: RefCell<BTreeSet<String>>,
}

impl<'a> Variables<'a> {
    pub(super) fn new(
        host: &'a Host<'a>,
        root: &Path,
        folders: &'a [(String, PathBuf)],
        settings: &'a FolderSettings,
    ) -> Self {
        let folder = slash_text(root);
        let separator = host.platform.path_separator().to_string();
        let mut known = BTreeMap::from([
            (
                "workspaceFolderBasename",
                folder.rsplit('/').next().unwrap_or_default().to_owned(),
            ),
            ("workspaceRoot", folder.clone()),
            ("cwd", folder.clone()),
            ("workspaceFolder", folder),
            ("pathSeparator", separator.clone()),
            ("/", separator),
        ]);
        if let Some(home) = host.home() {
            known.insert("userHome", home);
        }
        Self {
            host,
            root: root.to_path_buf(),
            folders,
            settings,
            known,
            defined: BTreeMap::new(),
            inputs: BTreeMap::new(),
            work_left: Cell::new(MAX_WORK),
            unresolved: RefCell::default(),
        }
    }

    /// Add the `env` block of a `c_cpp_properties.json`: a text or a list of
    /// texts by name.
    pub(super) fn define(&mut self, env: &Value) {
        for (name, value) in env.as_object().into_iter().flatten() {
            self.defined.insert(name.clone(), super::texts(value));
        }
    }

    /// Let the replacements be as much `work` from here on.
    pub(super) fn allow(&mut self, work: usize) {
        self.work_left.set(work);
    }

    pub(super) fn work_left(&self) -> usize {
        self.work_left.get()
    }

    /// Whether nothing more is replaced, for the work it has been so far.
    pub(super) fn is_exhausted(&self) -> bool {
        self.work_left.get() == 0
    }

    fn charge(&self, bytes: usize) {
        let left = self.work_left.get();
        self.work_left.set(left.saturating_sub(TEXT_WORK + bytes));
    }

    /// The references met so far that have no value here.
    pub(super) fn unresolved(&self) -> BTreeSet<String> {
        self.unresolved.borrow().clone()
    }

    /// Add the `inputs` a `tasks.json` asks for, which stand for their defaults.
    pub(super) fn define_inputs(&mut self, inputs: &Value) {
        for input in inputs.as_array().into_iter().flatten() {
            if let (Some(id), Some(default)) = (input["id"].as_str(), input["default"].as_str()) {
                self.inputs.insert(id.to_owned(), default.to_owned());
            }
        }
    }

    /// Add what the CMake Tools extension calls the project in `source_dir`.
    pub(super) fn open_project(&mut self, source_dir: &Path) {
        let folder = self.known["workspaceFolderBasename"].clone();
        let source_dir = slash_text(source_dir);
        let values = [
            ("sourceDirectory", source_dir),
            ("workspaceRootFolderName", folder),
        ];
        self.known.extend(values);
    }

    /// Take `file` for the one that is open in the editor.
    pub(super) fn open_file(&mut self, file: &Path) {
        let name = |path: &Path| {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        let dir = file.parent().unwrap_or(file);
        let relative = |path: &Path| match path.strip_prefix(&self.root) {
            Ok(path) if path.as_os_str().is_empty() => ".".to_owned(),
            Ok(path) => slash_text(path),
            Err(_) => slash_text(path),
        };
        let extension = file.extension().unwrap_or_default().to_string_lossy();
        let stem = file.file_stem().unwrap_or_default().to_string_lossy();
        let values = [
            ("file", slash_text(file)),
            ("fileBasename", name(file)),
            ("fileBasenameNoExtension", stem.into_owned()),
            ("fileExtname", format!(".{extension}")),
            ("fileDirname", slash_text(dir)),
            ("fileDirnameBasename", name(dir)),
            ("fileWorkspaceFolder", slash_text(&self.root)),
            ("relativeFile", relative(file)),
            ("relativeFileDirname", relative(dir)),
        ];
        self.known.extend(values);
    }

    /// `text` with every reference replaced, or `None` when one has no value:
    /// an include directory that starts with an unset variable would name a
    /// wrong place.
    pub(super) fn expand(&self, text: &str) -> Option<String> {
        let expanded = self.resolve(text);
        if let Some(reference) = expanded.missing {
            self.unresolved.borrow_mut().insert(reference);
            return None;
        }
        Some(expanded.text)
    }

    /// `text` with every reference replaced that has a value.
    pub(super) fn resolve(&self, text: &str) -> Expanded {
        let mut expanded = self.expand_nested(text, 0);
        if let (Some(rest), Some(home)) =
            (expanded.text.strip_prefix('~'), self.known.get("userHome"))
        {
            if rest.is_empty() || rest.starts_with(['/', '\\']) {
                expanded.text = format!("{home}{rest}");
            }
        }
        expanded
    }

    /// `entries` with every reference replaced and the entries that cannot be
    /// left out. An entry that is one reference to a list of the `env` block
    /// becomes the items of the list.
    pub(super) fn expand_list<'s>(
        &'s self,
        entries: &'s [String],
    ) -> impl Iterator<Item = String> + 's {
        let items = entries.iter().flat_map(|entry| {
            let list = self.list_named_by(entry);
            list.unwrap_or(slice::from_ref(entry))
        });
        items
            .take_while(|_| !self.is_exhausted())
            .filter_map(|item| self.expand(item))
            .filter(|text| !text.trim().is_empty())
    }

    fn list_named_by(&self, entry: &str) -> Option<&[String]> {
        let name = entry.strip_prefix("${")?.strip_suffix('}')?;
        let name = name
            .strip_prefix("env:")
            .or_else(|| name.strip_prefix("env."))
            .unwrap_or(name);
        let items = self.defined.get(name)?;
        (items.len() != 1).then_some(items)
    }

    fn expand_nested(&self, text: &str, depth: usize) -> Expanded {
        self.charge(text.len());
        let mut out = Expanded {
            text: String::new(),
            missing: None,
        };
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                break;
            };
            let (before, reference) = (&rest[..start], &rest[start..start + end + 3]);
            out.text.push_str(before);
            let value = self.value(&after[..end], depth);
            self.charge(value.as_ref().map_or(0, String::len));
            let value = value.and_then(|value| {
                let fits = out.text.len() + value.len() <= MAX_TEXT;
                fits.then_some(value).ok_or_else(|| reference.to_owned())
            });
            match value {
                Ok(value) => out.text.push_str(&value),
                Err(missing) => {
                    out.text.push_str(reference);
                    out.missing.get_or_insert(missing);
                    // A value that is not whole is none.
                    if depth > 0 {
                        return out;
                    }
                }
            }
            rest = &after[end + 1..];
        }
        out.text.push_str(rest);
        out
    }

    /// What `${name}` stands for, or the reference that has no value.
    fn value(&self, name: &str, depth: usize) -> Result<String, String> {
        let missing = || format!("${{{name}}}");
        if self.is_exhausted() || depth >= MAX_DEPTH {
            return Err(missing());
        }
        let found = match name.split_once([':', '.']) {
            Some(("env", variable)) => self.variable(variable),
            Some(("config", setting)) => self.setting(setting),
            Some(("workspaceFolder", folder)) => self.folder_named(folder),
            Some(("input", id)) => self.inputs.get(id).cloned().map(Found::Text),
            _ => match self.known.get(name) {
                Some(value) => Some(Found::Text(value.clone())),
                None => self.variable(name),
            },
        };
        match found.ok_or_else(missing)? {
            Found::Text(text) => Ok(text),
            Found::Nested(items) => {
                let mut value = String::new();
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        value.push_str(self.host.platform.list_separator());
                    }
                    let item = self.expand_nested(item, depth + 1);
                    if let Some(missing) = item.missing {
                        return Err(missing);
                    }
                    value.push_str(&item.text);
                    if value.len() > MAX_TEXT || self.is_exhausted() {
                        return Err(missing());
                    }
                }
                Ok(value)
            }
        }
    }

    /// A variable of the `env` block, else of the environment bhf runs in.
    fn variable(&self, name: &str) -> Option<Found<'_>> {
        match self.defined.get(name) {
            Some(items) => Some(Found::Nested(items)),
            None => (self.host.env)(name).map(Found::Text),
        }
    }

    fn setting(&self, name: &str) -> Option<Found<'_>> {
        match self.settings.get(name)? {
            Value::String(text) => Some(Found::Nested(slice::from_ref(text))),
            value @ (Value::Bool(_) | Value::Number(_)) => Some(Found::Text(value.to_string())),
            _ => None,
        }
    }

    fn folder_named(&self, name: &str) -> Option<Found<'_>> {
        self.folders
            .iter()
            .find(|(folder, _)| folder.eq_ignore_ascii_case(name))
            .map(|(_, path)| Found::Text(slash_text(path)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::vscode::Platform;
    use serde_json::json;

    fn host_env(name: &str) -> Option<String> {
        match name {
            "SDK" => Some("/opt/sdk".to_owned()),
            "HOME" => Some("/home/dev".to_owned()),
            _ => None,
        }
    }

    fn texts(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn references_stand_for_what_the_editor_gives_them() {
        let host = Host {
            platform: Platform::Linux,
            env: &host_env,
        };
        let folders = [
            ("app".to_owned(), PathBuf::from("/ws/app")),
            ("Shared Lib".to_owned(), PathBuf::from("/ws/shared")),
        ];
        let settings = json!({"my.version": 3, "my.inc": "${workspaceFolder}/i"});
        let settings = FolderSettings::from(settings);
        let mut variables = Variables::new(&host, Path::new("/ws/app"), &folders, &settings);
        variables.define(&json!({
            "dirs": ["${workspaceFolder}/a", "${env:SDK}/b"],
            "one": "${workspaceFolderBasename}-x",
        }));
        for (text, expected) in [
            ("${workspaceFolder}/include", "/ws/app/include"),
            ("${workspaceRoot}/include", "/ws/app/include"),
            ("${workspaceFolder:shared lib}/h", "/ws/shared/h"),
            ("${env:SDK}/include", "/opt/sdk/include"),
            ("${env.SDK}|${SDK}", "/opt/sdk|/opt/sdk"),
            ("${one}${/}${userHome}", "app-x//home/dev"),
            ("${config:my.inc}${config:my.version}", "/ws/app/i3"),
            ("~/inc", "/home/dev/inc"),
            ("a~b ${ $", "a~b ${ $"),
            ("${dirs}", "/ws/app/a:/opt/sdk/b"),
        ] {
            assert_eq!(variables.expand(text).as_deref(), Some(expected), "{text}");
        }
        let expand_list =
            |entries: &[&str]| -> Vec<String> { variables.expand_list(&texts(entries)).collect() };
        assert_eq!(
            expand_list(&["${dirs}", "", "${one}", "${env:dirs}"]),
            texts(&[
                "/ws/app/a",
                "/opt/sdk/b",
                "app-x",
                "/ws/app/a",
                "/opt/sdk/b"
            ])
        );
        assert!(variables.unresolved().is_empty());

        assert_eq!(
            expand_list(&["${env:NOPE}/x", "ok", "${command:cpp.x}"]),
            texts(&["ok"])
        );
        assert_eq!(variables.expand("${workspaceFolder:other}"), None);
        assert_eq!(variables.expand("${config:no.such}"), None);
        assert_eq!(
            variables.unresolved().into_iter().collect::<Vec<_>>(),
            texts(&[
                "${command:cpp.x}",
                "${config:no.such}",
                "${env:NOPE}",
                "${workspaceFolder:other}"
            ])
        );
    }

    /// A few bytes can stand for a long list many times, also for one that has
    /// no value in the end.
    #[test]
    fn every_text_of_a_list_counts_as_work() {
        let host = Host {
            platform: Platform::Linux,
            env: &host_env,
        };
        let settings = FolderSettings::default();
        for (last, expected) in [("a", Some(2_000)), ("${no}", None)] {
            let mut variables = Variables::new(&host, Path::new("/ws"), &[], &settings);
            let mut items = vec!["a"; 999];
            items.push(last);
            variables.define(&json!({"list": items}));
            let expand = || variables.expand("x${list}").map(|text| text.len());
            assert_eq!(expand(), expected);
            for _ in 0..MAX_WORK / (1_000 * TEXT_WORK) {
                expand();
            }
            assert!(variables.is_exhausted(), "{last}");
        }
    }

    /// Values that name each other end: in a cycle, and when each doubles the
    /// one before it.
    #[test]
    fn values_that_name_each_other_are_bounded() {
        let host = Host {
            platform: Platform::Linux,
            env: &host_env,
        };
        let settings = FolderSettings::default();
        let mut variables = Variables::new(&host, Path::new("/ws"), &[], &settings);
        let mut env = serde_json::Map::new();
        env.insert("loop".to_owned(), json!("${loop}/x"));
        env.insert("v0".to_owned(), json!("0123456789"));
        for level in 1..15 {
            let previous = format!("${{v{}}}", level - 1);
            env.insert(format!("v{level}"), json!(previous.repeat(20)));
        }
        variables.define(&Value::Object(env));
        assert_eq!(variables.expand("${loop}"), None);
        assert_eq!(variables.expand("${v2}").map(|text| text.len()), Some(4000));
        assert_eq!(variables.expand("${v14}"), None);
    }
}
