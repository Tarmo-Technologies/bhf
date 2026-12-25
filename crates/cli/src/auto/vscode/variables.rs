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
/// How many references are replaced for one folder.
const MAX_REFERENCES: usize = 200_000;
/// How deep values may name each other.
const MAX_DEPTH: usize = 16;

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
    /// Every folder of the workspace: `${workspaceFolder:NAME}`.
    folders: &'a [(String, PathBuf)],
    /// The settings `${config:NAME}` reads.
    settings: &'a Map<String, Value>,
    /// Values this module or its caller computed. Final: not expanded again.
    known: BTreeMap<&'static str, String>,
    /// Values the tree's files define, which may hold references themselves.
    defined: BTreeMap<String, Vec<String>>,
    references: Cell<usize>,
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
            ("workspaceFolder", folder),
            ("pathSeparator", separator.clone()),
            ("/", separator),
        ]);
        if let Some(home) = host.home() {
            known.insert("userHome", home);
        }
        Self {
            host,
            folders,
            settings,
            known,
            defined: BTreeMap::new(),
            references: Cell::new(MAX_REFERENCES),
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

    /// The references met so far that have no value here.
    pub(super) fn unresolved(&self) -> BTreeSet<String> {
        self.unresolved.borrow().clone()
    }

    /// `text` with every reference replaced, or `None` when one has no value:
    /// an include directory that starts with an unset variable would name a
    /// wrong place.
    pub(super) fn expand(&self, text: &str) -> Option<String> {
        let expanded = self.expand_nested(text, 0)?;
        match (expanded.strip_prefix('~'), self.known.get("userHome")) {
            (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
                Some(format!("{home}{rest}"))
            }
            _ => Some(expanded),
        }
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

    fn expand_nested(&self, text: &str, depth: usize) -> Option<String> {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                break;
            };
            let name = &after[..end];
            let value = self.value(name, depth)?;
            if out.len() + value.len() > MAX_TEXT {
                return self.no_value(name);
            }
            out.push_str(&rest[..start]);
            out.push_str(&value);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        Some(out)
    }

    /// What `${name}` stands for.
    fn value(&self, name: &str, depth: usize) -> Option<String> {
        let left = self.references.get().saturating_sub(1);
        self.references.set(left);
        if left == 0 || depth >= MAX_DEPTH {
            return self.no_value(name);
        }
        let found = match name.split_once([':', '.']) {
            Some(("env", variable)) => self.variable(variable),
            Some(("config", setting)) => self.setting(setting),
            Some(("workspaceFolder", folder)) => self.folder_named(folder),
            _ => match self.known.get(name) {
                Some(value) => Some(Found::Text(value.clone())),
                None => self.variable(name),
            },
        };
        match found {
            Some(Found::Text(text)) => Some(text),
            Some(Found::Nested(items)) => {
                let items: Option<Vec<String>> = items
                    .iter()
                    .map(|item| self.expand_nested(item, depth + 1))
                    .collect();
                Some(items?.join(self.host.platform.list_separator()))
            }
            None => self.no_value(name),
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

    /// Record that `${name}` has no value here.
    fn no_value(&self, name: &str) -> Option<String> {
        self.unresolved.borrow_mut().insert(format!("${{{name}}}"));
        None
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
