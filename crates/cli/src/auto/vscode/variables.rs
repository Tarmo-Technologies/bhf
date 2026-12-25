// SPDX-License-Identifier: Apache-2.0

//! `${...}` references in VS Code's files: the variables of the C/C++
//! extension (its `env` block, `${env:NAME}`, a bare `${NAME}`) and the
//! predefined ones of VS Code (`${workspaceFolder}`, `${config:NAME}`).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::Host;
use crate::auto::msbuild_import::slash_text;

/// The longest text one entry may become. A value of the `env` block may name
/// others, so a small file can describe a huge one.
const MAX_TEXT: usize = 64 * 1024;
/// How much the replacements for one folder may cost: a byte of their text
/// each, and [`REFERENCE_WORK`] for every reference.
const MAX_WORK: usize = 1 << 27;
const REFERENCE_WORK: usize = 64;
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
    Nested(Cow<'a, [String]>),
}

/// What the references in one folder's files stand for.
pub(super) struct Variables<'a> {
    host: &'a Host<'a>,
    /// The folder the files are for.
    root: PathBuf,
    /// Every folder of the workspace: `${workspaceFolder:NAME}`.
    folders: &'a [(String, PathBuf)],
    /// The settings `${config:NAME}` reads.
    settings: &'a Map<String, Value>,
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
        settings: &'a Map<String, Value>,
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

    /// Whether nothing more is replaced, for the work it has been so far.
    pub(super) fn is_exhausted(&self) -> bool {
        self.work_left.get() == 0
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
    pub(super) fn expand_list(&self, entries: &[String]) -> Vec<String> {
        entries
            .iter()
            .flat_map(|entry| match self.list_named_by(entry) {
                Some(items) => items.iter().filter_map(|item| self.expand(item)).collect(),
                None => self.expand(entry).into_iter().collect::<Vec<_>>(),
            })
            .filter(|entry| !entry.trim().is_empty())
            .collect()
    }

    fn list_named_by(&self, entry: &str) -> Option<&Vec<String>> {
        let name = entry.strip_prefix("${")?.strip_suffix('}')?;
        let name = name
            .strip_prefix("env:")
            .or_else(|| name.strip_prefix("env."))
            .unwrap_or(name);
        self.defined.get(name).filter(|items| items.len() != 1)
    }

    fn expand_nested(&self, text: &str, depth: usize) -> Expanded {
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
            let value = self.value(&after[..end], depth).and_then(|value| {
                let work = self.work_left.get();
                self.work_left
                    .set(work.saturating_sub(REFERENCE_WORK + value.len()));
                match out.text.len() + value.len() > MAX_TEXT {
                    true => Err(reference.to_owned()),
                    false => Ok(value),
                }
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
                let mut values = Vec::new();
                for item in items.iter() {
                    let value = self.expand_nested(item, depth + 1);
                    if let Some(missing) = value.missing {
                        return Err(missing);
                    }
                    values.push(value.text);
                }
                Ok(values.join(self.host.platform.list_separator()))
            }
        }
    }

    /// A variable of the `env` block, else of the environment bhf runs in.
    fn variable(&self, name: &str) -> Option<Found<'_>> {
        match self.defined.get(name) {
            Some(items) => Some(Found::Nested(Cow::Borrowed(items))),
            None => (self.host.env)(name).map(Found::Text),
        }
    }

    fn setting(&self, name: &str) -> Option<Found<'_>> {
        match self.settings.get(name)? {
            Value::String(text) => Some(Found::Nested(Cow::Owned(vec![text.clone()]))),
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
        let mut variables = Variables::new(
            &host,
            Path::new("/ws/app"),
            &folders,
            settings.as_object().unwrap(),
        );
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
        assert_eq!(
            variables.expand_list(&texts(&["${dirs}", "", "${one}", "${env:dirs}"])),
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
            variables.expand_list(&texts(&["${env:NOPE}/x", "ok", "${command:cpp.x}"])),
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

    /// Values that name each other end: in a cycle, and when each doubles the
    /// one before it.
    #[test]
    fn values_that_name_each_other_are_bounded() {
        let host = Host {
            platform: Platform::Linux,
            env: &host_env,
        };
        let settings = Map::new();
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
