// SPDX-License-Identifier: Apache-2.0

//! The configure presets of a CMake project, in its `CMakePresets.json` and
//! `CMakeUserPresets.json` (cmake-presets(7)).
//!
//! CMake uses no preset of files with an error in them. This reading leaves
//! out the presets the error is in, and does not ask whether the version a
//! file declares has the fields and macros it uses.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::tree::Tree;
use super::workspace;
use super::{texts, Host, Platform};
use crate::auto::msbuild_import::{resolve_path, slash_text};

/// The files the presets of a project start from: the developer's own, which
/// include the project's, go first.
const FILES: [&str; 2] = ["CMakeUserPresets.json", "CMakePresets.json"];
/// How many files, and how many presets, one project may have.
const MAX_FILES: usize = 32;
const MAX_PRESETS: usize = 500;
/// The longest value a text may become.
const MAX_TEXT: usize = 64 * 1024;
/// How deep environment variables may name each other.
const MAX_DEPTH: usize = 64;
/// How much the presets of one project may cost to work out: one for each
/// field, name of a parent and byte of a value, and more for a macro or a
/// regular expression.
const MAX_WORK: usize = 1 << 24;
const MACRO_WORK: usize = 64;
const REGEX_WORK: usize = 1 << 14;
/// The largest regular expression, compiled.
const MAX_REGEX_BYTES: usize = 1 << 18;

/// The presets of one project.
pub(super) struct Presets<'a> {
    host: &'a Host<'a>,
    tree: &'a Tree,
    source_dir: PathBuf,
    files: Vec<File>,
    /// The presets in the order `cmake --list-presets` prints them.
    order: Vec<Entry>,
    by_name: HashMap<String, usize>,
    /// What is left of [`MAX_WORK`].
    work_left: Cell<usize>,
}

/// Where a preset is written: its file and its place in it.
struct Entry {
    file: usize,
    index: usize,
    /// The presets it inherits from, or why they cannot be named.
    parents: Result<Vec<usize>, String>,
}

struct File {
    path: PathBuf,
    version: u64,
    presets: Vec<Value>,
}

/// A value and the file it is written in.
type Written<'p, T> = (&'p T, &'p File);

/// The value of a CMake cache variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CacheVariable {
    /// Its type, when one is given.
    pub kind: Option<String>,
    pub value: String,
}

/// A preset that can be used here, with all it inherits.
#[derive(Debug, Default)]
pub(super) struct Preset {
    pub name: String,
    /// The file that defines it.
    pub file: PathBuf,
    pub variables: BTreeMap<String, CacheVariable>,
    pub environment: BTreeMap<String, String>,
    /// Its build directory, which a relative toolchain file is sought in.
    pub binary_dir: Option<String>,
}

/// Whether a file called `name` holds presets of the project in its directory.
pub(super) fn is_presets_file(name: &str) -> bool {
    FILES.contains(&name)
}

impl<'a> Presets<'a> {
    /// The presets of the project in `source_dir`, when it has a file for them.
    pub(super) fn read(
        host: &'a Host<'a>,
        tree: &'a Tree,
        source_dir: &Path,
        notes: &mut Vec<String>,
    ) -> Option<Self> {
        let mut presets = Self {
            host,
            tree,
            source_dir: source_dir.to_path_buf(),
            files: Vec::new(),
            order: Vec::new(),
            by_name: HashMap::new(),
            work_left: Cell::new(MAX_WORK),
        };
        let files = FILES.map(|name| source_dir.join(name));
        let mut files = files.iter().filter(|path| path.is_file()).peekable();
        files.peek()?;
        for file in files {
            presets.load(file, notes);
        }
        presets.find_parents();
        Some(presets)
    }

    /// Add the presets of the file at `path`, then those of the files it
    /// includes.
    fn load(&mut self, path: &Path, notes: &mut Vec<String>) {
        let is_read = self.files.iter().any(|file| file.path == path);
        if is_read || self.files.len() >= MAX_FILES {
            return;
        }
        let Some(mut document) = workspace::read(self.tree, path, |_| true, notes) else {
            return;
        };
        let presets = match document.get_mut("configurePresets").map(Value::take) {
            Some(Value::Array(presets)) => presets,
            _ => Vec::new(),
        };
        let file = self.files.len();
        for (index, preset) in presets.iter().enumerate() {
            let Some(name) = preset["name"].as_str() else {
                continue;
            };
            if self.order.len() < MAX_PRESETS && !self.by_name.contains_key(name) {
                self.by_name.insert(name.to_owned(), self.order.len());
                let parents = Ok(Vec::new());
                self.order.push(Entry {
                    file,
                    index,
                    parents,
                });
            }
        }
        self.files.push(File {
            path: path.to_path_buf(),
            version: document["version"].as_u64().unwrap_or_default(),
            presets,
        });
        let base = path.parent().unwrap_or(path);
        for include in texts(&document["include"]) {
            let expanded = expand(&include, &|namespace, name| match namespace {
                "env" => Err("$env{}".to_owned()),
                _ => self.known(base, namespace, name),
            });
            match expanded.map(|include| resolve_path(base, &include)) {
                Ok(file) if file.is_file() && self.tree.holds(&file) => self.load(&file, notes),
                _ => notes.push(format!(
                    "{}: includes {include}, which is not a file of the scanned tree",
                    self.tree.display(path)
                )),
            }
        }
    }

    fn find_parents(&mut self) {
        for at in 0..self.order.len() {
            let names = texts(&self.at(at).0["inherits"]);
            let parents = names.iter().map(|name| match self.by_name.get(name) {
                Some(parent) => Ok(*parent),
                None => Err(format!("it inherits from {name}, which there is none of")),
            });
            self.order[at].parents = parents.collect();
        }
    }

    /// The names of the presets that can be asked for.
    pub(super) fn names(&self) -> impl Iterator<Item = String> + '_ {
        let presets = (0..self.order.len()).map(|at| self.at(at).0);
        let shown = presets.filter(|preset| preset["hidden"].as_bool() != Some(true));
        shown.filter_map(|preset| Some(preset["name"].as_str()?.to_owned()))
    }

    /// The preset called `name`, or why it cannot be used here; `None` when
    /// there is no such preset.
    pub(super) fn named(&self, name: &str) -> Option<Result<Preset, String>> {
        self.by_name.get(name).map(|at| self.resolve(*at))
    }

    /// The presets that can be used here, in their order.
    pub(super) fn usable(&self) -> impl Iterator<Item = Preset> + '_ {
        (0..self.order.len()).filter_map(|at| self.resolve(at).ok())
    }

    fn at(&self, at: usize) -> Written<'_, Value> {
        let entry = &self.order[at];
        let file = &self.files[entry.file];
        (&file.presets[entry.index], file)
    }

    fn spend(&self, work: usize) -> Result<(), String> {
        let left = self.work_left.get().saturating_sub(work);
        self.work_left.set(left);
        match left {
            0 => Err("the presets are too much to work out".to_owned()),
            _ => Ok(()),
        }
    }

    fn resolve(&self, at: usize) -> Result<Preset, String> {
        let (preset, file) = self.at(at);
        if preset["hidden"].as_bool() == Some(true) {
            return Err("it is hidden: a base for others".to_owned());
        }
        let lineage = self.lineage(at, |_| false)?;
        let generator = self.text(&lineage, "generator");
        let generator = generator.map_or("", |(name, _)| name);
        if !has_generator(self.host.platform, generator) {
            return Err(format!(
                "its generator, {generator}, is not for this system"
            ));
        }
        let environment = self.map(&lineage, "environment")?;
        let macros = Macros {
            presets: self,
            name: preset["name"].as_str().unwrap_or_default(),
            generator,
            file,
            environment: &environment,
            known: RefCell::default(),
            depth: Cell::new(0),
        };
        if let Some(condition) = self.condition(at)? {
            if !macros.holds(condition)? {
                return Err("its condition does not hold here".to_owned());
            }
        }
        let text = |key: &str| {
            let text = self.text(&lineage, key);
            text.map(|text| macros.expand(text)).transpose()
        };
        let mut variables = BTreeMap::new();
        for (name, (value, file)) in self.map(&lineage, "cacheVariables")? {
            if !is_variable_name(name) {
                continue;
            }
            if let Some((kind, value)) = cache_value(value) {
                let value = macros.expand((&value, file))?;
                variables.insert(name.to_owned(), CacheVariable { kind, value });
            }
        }
        // These fields go before cache variables of the same name.
        let toolchain = text("toolchainFile")?;
        let install_dir = text("installDir")?;
        let install_dir = install_dir.map(|dir| slash_text(&resolve_path(&self.source_dir, &dir)));
        for (name, kind, value) in [
            ("CMAKE_TOOLCHAIN_FILE", "FILEPATH", toolchain),
            ("CMAKE_INSTALL_PREFIX", "PATH", install_dir),
        ] {
            if let Some(value) = value {
                let kind = Some(kind.to_owned());
                variables.insert(name.to_owned(), CacheVariable { kind, value });
            }
        }
        let names = environment.keys().filter(|name| is_variable_name(name));
        let mut environment = BTreeMap::new();
        for name in names {
            if let Some(value) = macros.variable(name)? {
                environment.insert((*name).to_owned(), value);
            }
        }
        Ok(Preset {
            name: macros.name.to_owned(),
            file: file.path.clone(),
            variables,
            environment,
            binary_dir: text("binaryDir")?,
        })
    }

    /// The preset at `at` and all it inherits from, each before its own
    /// parents and those before the next parent: the first of them that has a
    /// field gives it. What a preset that `ends` it inherits is not asked.
    fn lineage(&self, at: usize, ends: impl Fn(&Value) -> bool) -> Result<Vec<usize>, String> {
        let mut lineage = Vec::new();
        let mut seen = vec![false; self.order.len()];
        let mut stack = vec![at];
        while let Some(at) = stack.pop() {
            if std::mem::replace(&mut seen[at], true) {
                continue;
            }
            lineage.push(at);
            let parents = self.order[at].parents.as_ref().map_err(String::clone)?;
            self.spend(1 + parents.len())?;
            if !ends(self.at(at).0) {
                stack.extend(parents.iter().rev().filter(|parent| !seen[**parent]));
            }
        }
        Ok(lineage)
    }

    /// The condition of the preset at `at`: its own or the first it inherits.
    /// One that is `null` holds, and is not inherited.
    fn condition(&self, at: usize) -> Result<Option<Written<'_, Value>>, String> {
        let asked = self.lineage(at, |preset| preset.get("condition").is_some())?;
        let mut conditions = asked.into_iter().filter_map(|at| {
            let (preset, file) = self.at(at);
            Some((preset.get("condition")?, file))
        });
        Ok(conditions.find(|(condition, _)| !condition.is_null()))
    }

    fn text(&self, lineage: &[usize], key: &str) -> Option<Written<'_, str>> {
        lineage.iter().find_map(|at| {
            let (preset, file) = self.at(*at);
            let text = preset[key].as_str().filter(|text| !text.is_empty())?;
            Some((text, file))
        })
    }

    fn map(
        &self,
        lineage: &[usize],
        key: &str,
    ) -> Result<BTreeMap<&str, Written<'_, Value>>, String> {
        let mut map = BTreeMap::new();
        for at in lineage {
            let (preset, file) = self.at(*at);
            let Some(entries) = preset[key].as_object() else {
                continue;
            };
            self.spend(entries.len())?;
            for (name, value) in entries {
                map.entry(name.as_str()).or_insert((value, file));
            }
        }
        Ok(map)
    }

    /// What `$namespace{name}` stands for in any file, here one in the
    /// directory `dir`.
    fn known(&self, dir: &Path, namespace: &str, name: &str) -> Result<String, String> {
        let parent = |path: &Path| slash_text(path.parent().unwrap_or(path));
        Ok(match (namespace, name) {
            ("", "sourceDir") => slash_text(&self.source_dir),
            ("", "sourceParentDir") => parent(&self.source_dir),
            ("", "sourceDirName") => {
                let name = self.source_dir.file_name().unwrap_or_default();
                name.to_string_lossy().into_owned()
            }
            ("", "hostSystemName") => system_name(self.host.platform).to_owned(),
            ("", "fileDir") => slash_text(dir),
            ("", "dollar") => "$".to_owned(),
            ("", "pathListSep") => self.host.platform.list_separator().to_owned(),
            ("env" | "penv", name) if !name.is_empty() => (self.host.env)(name).unwrap_or_default(),
            _ => return Err(format!("${namespace}{{{name}}} has no value here")),
        })
    }
}

/// What the macros in the texts of one preset stand for.
struct Macros<'p> {
    presets: &'p Presets<'p>,
    name: &'p str,
    generator: &'p str,
    file: &'p File,
    environment: &'p BTreeMap<&'p str, Written<'p, Value>>,
    /// The variables of the environment worked out so far, and `None` for one
    /// that is being worked out.
    known: RefCell<HashMap<String, Option<String>>>,
    depth: Cell<usize>,
}

impl Macros<'_> {
    fn expand(&self, (text, file): Written<str>) -> Result<String, String> {
        self.presets.spend(1 + text.len())?;
        expand(text, &|namespace, name| {
            let value = match (namespace, name) {
                ("", "presetName" | "configurePresetName") => self.name.to_owned(),
                ("", "generator") => self.generator.to_owned(),
                ("env", name) if self.environment.contains_key(name) => {
                    let own = self.variable(name)?;
                    own.unwrap_or_else(|| (self.presets.host.env)(name).unwrap_or_default())
                }
                _ => {
                    // Since this version, the file the macro is written in.
                    let file = if file.version >= 12 { file } else { self.file };
                    let dir = file.path.parent().unwrap_or(&file.path);
                    self.presets.known(dir, namespace, name)?
                }
            };
            self.presets.spend(MACRO_WORK + value.len())?;
            Ok(value)
        })
    }

    /// The value the preset gives the environment variable `name`; none when
    /// it is unset.
    fn variable(&self, name: &str) -> Result<Option<String>, String> {
        let Some((value, file)) = self.environment.get(name) else {
            return Ok(None);
        };
        let Some(text) = value.as_str() else {
            return Ok(None);
        };
        match self.known.borrow().get(name) {
            Some(Some(value)) => return Ok(Some(value.clone())),
            Some(None) => return Err(format!("$env{{{name}}} names itself")),
            None => {}
        }
        if self.depth.get() >= MAX_DEPTH {
            return Err("environment variables name each other too deep".to_owned());
        }
        self.known.borrow_mut().insert(name.to_owned(), None);
        self.depth.set(self.depth.get() + 1);
        let value = self.expand((text, file))?;
        self.depth.set(self.depth.get() - 1);
        let known = Some(value.clone());
        self.known.borrow_mut().insert(name.to_owned(), known);
        Ok(Some(value))
    }

    /// Whether `condition` holds here.
    fn holds(&self, (condition, file): Written<Value>) -> Result<bool, String> {
        if let Value::Bool(holds) = condition {
            return Ok(*holds);
        }
        let invalid = || format!("a condition CMake does not know: {condition}");
        let text = |key: &str| {
            let text = condition[key].as_str().ok_or_else(invalid)?;
            self.expand((text, file))
        };
        let list = |key: &str| condition[key].as_array().ok_or_else(invalid);
        let kind = condition["type"].as_str().ok_or_else(invalid)?;
        match kind {
            "const" => condition["value"].as_bool().ok_or_else(invalid),
            "equals" | "notEquals" => Ok((text("lhs")? == text("rhs")?) == (kind == "equals")),
            "inList" | "notInList" => {
                let sought = text("string")?;
                for item in list("list")? {
                    if self.expand((item.as_str().ok_or_else(invalid)?, file))? == sought {
                        return Ok(kind == "inList");
                    }
                }
                Ok(kind == "notInList")
            }
            "matches" | "notMatches" => {
                self.presets.spend(REGEX_WORK)?;
                let regex = regex::RegexBuilder::new(&text("regex")?)
                    .size_limit(MAX_REGEX_BYTES)
                    .build()
                    .map_err(|_| invalid())?;
                Ok(regex.is_match(&text("string")?) == (kind == "matches"))
            }
            "anyOf" | "allOf" => {
                for part in list("conditions")? {
                    if self.holds((part, file))? == (kind == "anyOf") {
                        return Ok(kind == "anyOf");
                    }
                }
                Ok(kind == "allOf")
            }
            "not" => self
                .holds((&condition["condition"], file))
                .map(|holds| !holds),
            _ => Err(invalid()),
        }
    }
}

/// `text` with each `$namespace{name}` replaced by its `value`. As in CMake, a
/// `$` that starts no macro is text, and so is what was read to see that.
fn expand(
    text: &str,
    value: &dyn Fn(&str, &str) -> Result<String, String>,
) -> Result<String, String> {
    const NAMESPACES: [&str; 4] = ["", "env", "penv", "vendor"];
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let mut namespaces = NAMESPACES.iter();
        let found = namespaces.find_map(|namespace| {
            let name = after.strip_prefix(namespace)?.strip_prefix('{')?;
            Some((*namespace, name))
        });
        if let Some((namespace, inner)) = found {
            let end = inner.find('}').ok_or("a macro does not end")?;
            out.push_str(&value(namespace, &inner[..end])?);
            if out.len() > MAX_TEXT {
                return Err("a value is too long".to_owned());
            }
            rest = &inner[end + 1..];
            continue;
        }
        let ends = |at: usize, ch: char| {
            let read = &after[..at + ch.len_utf8()];
            !NAMESPACES
                .iter()
                .any(|namespace| namespace.starts_with(read))
        };
        let mut read = after.char_indices().filter(|(at, ch)| ends(*at, *ch));
        let end = read
            .next()
            .map_or(after.len(), |(at, ch)| at + ch.len_utf8());
        out.push('$');
        out.push_str(&after[..end]);
        rest = &after[end..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The type and text of a cache variable; none for one that is unset.
pub(super) fn cache_value(value: &Value) -> Option<(Option<String>, String)> {
    match value {
        Value::Bool(value) => {
            let text = if *value { "TRUE" } else { "FALSE" };
            Some((Some("BOOL".to_owned()), text.to_owned()))
        }
        Value::String(text) => Some((None, text.clone())),
        Value::Number(number) => Some((None, number.to_string())),
        Value::Object(fields) => {
            let (_, text) = cache_value(fields.get("value")?)?;
            let kind = fields.get("type").and_then(Value::as_str);
            let is_type = |kind: &&str| !kind.is_empty() && kind.chars().all(char::is_alphabetic);
            Some((kind.filter(is_type).map(str::to_owned), text))
        }
        _ => None,
    }
}

/// Whether a command line can set a variable called `name`.
pub(super) fn is_variable_name(name: &str) -> bool {
    let is_plain = |ch: char| ch.is_ascii_alphanumeric() || "_-+./".contains(ch);
    !name.is_empty() && !name.starts_with('-') && name.chars().all(is_plain)
}

/// Whether CMake has the generator called `name` on `platform`.
fn has_generator(platform: Platform, name: &str) -> bool {
    const OF_WINDOWS: [&str; 5] = ["Visual Studio", "NMake", "Borland", "MSYS", "MinGW"];
    let is_of_windows = OF_WINDOWS.iter().any(|start| name.starts_with(start));
    match platform {
        Platform::Windows => name != "Xcode",
        Platform::Linux => name != "Xcode" && !is_of_windows,
        Platform::Mac => !is_of_windows,
    }
}

/// The system's name in CMake.
fn system_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => "Windows",
        Platform::Linux => "Linux",
        Platform::Mac => "Darwin",
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::write;
    use super::super::Platform;
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;
    use harness_gen::build_safety::make_path;
    use serde_json::{json, Value};

    fn env(name: &str) -> Option<String> {
        (name == "SDK").then(|| "/opt/sdk".to_owned())
    }

    /// The presets of the project in `root`, with the notes on its files.
    fn read<T>(root: &Path, platform: Platform, see: impl FnOnce(&Presets, &[String]) -> T) -> T {
        let host = Host {
            platform,
            env: &env,
        };
        let tree = Tree::new(root, Path::new("/nowhere"));
        let mut notes = Vec::new();
        let presets = Presets::read(&host, &tree, tree.root(), &mut notes).unwrap();
        see(&presets, &notes)
    }

    /// The variables of a preset, a word each, with `root` written `ROOT`.
    fn variables(root: &Path, preset: &Preset) -> String {
        let root = make_path(&normalize_lexically(root));
        let shown = preset.variables.iter().map(|(name, variable)| {
            let kind = variable.kind.iter().map(|kind| format!(":{kind}"));
            let kind: String = kind.collect();
            format!("{name}{kind}={}", variable.value.replace(&root, "ROOT"))
        });
        shown.collect::<Vec<_>>().join(" ")
    }

    /// A project with one file of presets.
    fn one_file(configure_presets: Value) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        let text = json!({"version": 6, "configurePresets": configure_presets}).to_string();
        write(temp.path(), "CMakePresets.json", &text);
        temp
    }

    #[test]
    fn a_preset_takes_what_it_lacks_from_those_it_inherits() {
        let temp = one_file(json!([
            {
                "name": "root", "hidden": true,
                "toolchainFile": "${sourceDir}/tc.cmake",
                "cacheVariables": {"A": "root", "B": "root", "C": "root", "D": "root", "GONE": "root"},
                "environment": {"E": "root", "NONE": "root"}
            },
            {
                "name": "one", "hidden": true, "inherits": "root",
                "cacheVariables": {"B": "one", "FLAG": true},
                "environment": {"E": "one-$penv{SDK}"}
            },
            {
                "name": "two", "hidden": true,
                "cacheVariables": {"B": "two", "C": "two", "T": {"type": "PATH", "value": "two"}},
                "installDir": "out"
            },
            {
                "name": "use", "inherits": ["one", "two"],
                "cacheVariables": {
                    "A": "use $env{E}", "GONE": null, "OFF": {"type": "BOOL", "value": false}
                },
                "environment": {"NONE": null}
            }
        ]));
        read(temp.path(), Platform::Linux, |presets, notes| {
            assert!(notes.is_empty(), "{notes:?}");
            let usable: Vec<Preset> = presets.usable().collect();
            assert_eq!(usable.len(), 1, "hidden presets are not for use");
            let preset = &usable[0];
            assert_eq!(preset.name, "use");
            assert_eq!(
                variables(temp.path(), preset),
                "A=use one-/opt/sdk B=one C=root CMAKE_INSTALL_PREFIX:PATH=ROOT/out \
                 CMAKE_TOOLCHAIN_FILE:FILEPATH=ROOT/tc.cmake D=root FLAG:BOOL=TRUE \
                 OFF:BOOL=FALSE T:PATH=two"
            );
            let environment = BTreeMap::from([("E".to_owned(), "one-/opt/sdk".to_owned())]);
            assert_eq!(preset.environment, environment);
            assert!(presets.named("one").unwrap().is_err());
            assert!(presets.named("none").is_none());
        });
    }

    #[test]
    fn macros_stand_for_what_cmake_gives_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("app");
        let cases = [
            ("${sourceDir}/x", "ROOT/x"),
            ("${sourceParentDir}", "PARENT"),
            ("${sourceDirName}", "app"),
            ("${presetName}", "p"),
            ("${generator}", "Ninja"),
            ("${hostSystemName}", "Darwin"),
            ("${fileDir}", "ROOT"),
            ("${dollar}{x}", "${x}"),
            ("a${pathListSep}b", "a:b"),
            ("$env{SDK}/i", "/opt/sdk/i"),
            ("$penv{SDK}|$penv{OWN}|$env{OWN}", "/opt/sdk||p/opt/sdk"),
            ("[$env{NOT_SET}]", "[]"),
            (
                "a$b $ c$ $x{y} $envy{z} $en{v}",
                "a$b $ c$ $x{y} $envy{z} $en{v}",
            ),
            ("$$env{SDK}", "$$env{SDK}"),
        ];
        let texts: BTreeMap<String, &str> = cases
            .iter()
            .enumerate()
            .map(|(index, (text, _))| (format!("V{index}"), *text))
            .collect();
        let presets = json!([
            {"name": "base", "hidden": true, "cacheVariables": texts,
             "environment": {"OWN": "${presetName}$env{SDK}"}},
            {"name": "p", "generator": "Ninja", "inherits": ["base"]}
        ]);
        let text = json!({"version": 6, "configurePresets": presets}).to_string();
        write(&root, "CMakePresets.json", &text);
        read(&root, Platform::Mac, |presets, _| {
            let preset = presets.named("p").unwrap().unwrap();
            let parent = make_path(&normalize_lexically(temp.path()));
            for (index, (text, expected)) in cases.iter().enumerate() {
                let value = &preset.variables[&format!("V{index}")].value;
                let expected = expected.replace("ROOT", "PARENT/app");
                assert_eq!(value, &expected.replace("PARENT", &parent), "{text}");
            }
        });
    }

    #[test]
    fn a_condition_says_where_a_preset_can_be_used() {
        let equals = |lhs: &str| json!({"type": "equals", "lhs": lhs, "rhs": "${hostSystemName}"});
        for (condition, expected) in [
            (json!(true), true),
            (json!(false), false),
            (json!({"type": "const", "value": false}), false),
            (equals("Linux"), true),
            (equals("Windows"), false),
            (
                json!({"type": "notEquals", "lhs": "a", "rhs": "$env{SDK}"}),
                true,
            ),
            (
                json!({"type": "inList", "string": "${hostSystemName}", "list": ["Darwin", "Linux"]}),
                true,
            ),
            (
                json!({"type": "notInList", "string": "a", "list": ["a", "${no}"]}),
                false,
            ),
            (
                json!({"type": "matches", "string": "${hostSystemName}", "regex": "^(Li|Da)[a-z]+$"}),
                true,
            ),
            (
                json!({"type": "notMatches", "string": "abc", "regex": "b"}),
                false,
            ),
            (
                json!({"type": "anyOf", "conditions": [false, equals("Linux"), {"type": "no"}]}),
                true,
            ),
            (
                json!({"type": "allOf", "conditions": [equals("Linux"), false]}),
                false,
            ),
            (json!({"type": "allOf", "conditions": []}), true),
            (json!({"type": "not", "condition": equals("Windows")}), true),
            // What CMake refuses holds nowhere.
            (
                json!({"type": "matches", "string": "a", "regex": "("}),
                false,
            ),
            (json!({"type": "other"}), false),
            (
                json!({"type": "not", "condition": {"type": "other"}}),
                false,
            ),
            (json!("Linux"), false),
        ] {
            let temp = one_file(json!([
                {"name": "base", "hidden": true, "condition": condition},
                {"name": "p", "inherits": "base"},
                {"name": "free", "inherits": "base", "condition": null},
                {"name": "heir", "inherits": ["free", "base"]},
            ]));
            read(temp.path(), Platform::Linux, |presets, _| {
                let names: Vec<String> = presets.usable().map(|preset| preset.name).collect();
                let all: &[&str] = if expected {
                    &["p", "free", "heir"]
                } else {
                    &["free"]
                };
                assert_eq!(names, all, "{condition}");
            });
        }
    }

    /// CMake offers no preset for a generator it does not have.
    #[test]
    fn a_preset_is_for_the_systems_that_have_its_generator() {
        let temp = one_file(json!([
            {"name": "vs", "generator": "Visual Studio 17 2022"},
            {"name": "nmake", "generator": "NMake Makefiles"},
            {"name": "xcode", "generator": "Xcode"},
            {"name": "ninja", "generator": "Ninja Multi-Config"},
            {"name": "heir", "inherits": "vs"},
            {"name": "own", "inherits": "vs", "generator": "Unix Makefiles"},
        ]));
        for (platform, expected) in [
            (
                Platform::Windows,
                &["vs", "nmake", "ninja", "heir", "own"][..],
            ),
            (Platform::Linux, &["ninja", "own"]),
            (Platform::Mac, &["xcode", "ninja", "own"]),
        ] {
            read(temp.path(), platform, |presets, _| {
                let names: Vec<String> = presets.usable().map(|preset| preset.name).collect();
                assert_eq!(names, expected, "{platform:?}");
            });
        }
    }

    /// The user's file goes first and includes the project's. Off version 12,
    /// `${fileDir}` is the directory of the preset that is used.
    #[test]
    fn presets_come_from_all_files_that_are_included() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        let file = |name: &str, version: u32, include: Value, presets: Value| {
            let text = json!({"version": version, "include": include, "configurePresets": presets});
            write(&root, name, &text.to_string());
        };
        let dir = |name: &str, variable: &str| json!({"name": name, "cacheVariables": {(variable): "${fileDir}"}});
        file(
            "CMakeUserPresets.json",
            9,
            json!([
                "${sourceDir}/own/a.json",
                "$penv{NO}gone.json",
                "../out.json"
            ]),
            json!([{"name": "mine", "inherits": ["old", "new", "project"]}]),
        );
        write(
            temp.path(),
            "out.json",
            r#"{"version": 4, "configurePresets": [{"name": "out"}]}"#,
        );
        file(
            "own/a.json",
            4,
            json!(["b/b.json"]),
            json!([dir("old", "OLD")]),
        );
        file(
            "own/b/b.json",
            12,
            json!(["../a.json"]),
            json!([dir("new", "NEW")]),
        );
        file(
            "CMakePresets.json",
            4,
            json!([]),
            json!([dir("project", "PROJECT")]),
        );
        read(&root, Platform::Linux, |presets, notes| {
            let names: Vec<String> = presets.usable().map(|preset| preset.name).collect();
            assert_eq!(names, ["mine", "old", "new", "project"]);
            let mine = presets.named("mine").unwrap().unwrap();
            assert_eq!(
                variables(&root, &mine),
                "NEW=ROOT/own/b OLD=ROOT PROJECT=ROOT"
            );
            assert!(mine.file.ends_with("CMakeUserPresets.json"));
            let old = presets.named("old").unwrap().unwrap();
            assert_eq!(variables(&root, &old), "OLD=ROOT/own");
            assert_eq!(notes.len(), 2, "{notes:?}");
            assert!(notes[0].contains("gone.json"), "{notes:?}");
            assert!(notes[1].contains("../out.json"), "{notes:?}");
        });
    }

    /// An error is that of the preset it is in.
    #[test]
    fn a_preset_that_cannot_be_worked_out_is_left_out() {
        let broken = |value: &str| json!({"name": value, "cacheVariables": {"X": value}});
        let temp = one_file(json!([
            broken("${noSuch}"),
            broken("$vendor{x.y}"),
            broken("${sourceDir"),
            broken("$env{}"),
            {"name": "cycle", "environment": {"A": "$env{B}", "B": "$env{A}"}},
            {"name": "orphan", "inherits": "nobody"},
            {"name": "self", "inherits": "self", "cacheVariables": {"X": "x"}},
            {"name": "good", "cacheVariables": {"X": "x"}},
            {"name": "good", "cacheVariables": {"X": "another"}},
            {"name": "odd", "cacheVariables": {"": "a", "A=B": "a", "N": 5, "L": ["a"], "V": {"type": "STRING"}},
             "environment": {"": "a", "A=B": "a", "N": 5}},
        ]));
        read(temp.path(), Platform::Linux, |presets, _| {
            let usable: Vec<Preset> = presets.usable().collect();
            let names: Vec<&str> = usable.iter().map(|preset| preset.name.as_str()).collect();
            assert_eq!(names, ["self", "good", "odd"]);
            assert_eq!(variables(temp.path(), &usable[1]), "X=x");
            assert_eq!(variables(temp.path(), &usable[2]), "N=5");
            assert!(usable[2].environment.is_empty());
            let reason = presets.named("orphan").unwrap().unwrap_err();
            assert!(reason.contains("nobody"), "{reason}");
        });
    }

    /// Presets that inherit from each other, and values that name each other,
    /// can describe far more than a file holds.
    #[test]
    fn hostile_presets_end() {
        let diamond = |index: usize| {
            let below: Vec<String> = (0..index).rev().map(|below| format!("p{below}")).collect();
            json!({"name": format!("p{index}"), "inherits": below})
        };
        let doubling: BTreeMap<String, String> = (1..40)
            .map(|level| {
                (
                    format!("E{level}"),
                    format!("$env{{E{}}}", level - 1).repeat(20),
                )
            })
            .chain([("E0".to_owned(), "0123456789".to_owned())])
            .collect();
        let chain: BTreeMap<String, String> = (0..100_000)
            .map(|level| (format!("C{level}"), format!("$env{{C{}}}", level + 1)))
            .collect();
        let regex = json!({"type": "matches", "string": "a", "regex": "((a{1000}){1000}){1000}"});
        let mut presets: Vec<Value> = (0..400).map(diamond).collect();
        presets.push(json!({"name": "doubling", "environment": doubling}));
        presets.push(json!({"name": "chain", "environment": chain}));
        presets.push(json!({"name": "regex", "condition": regex}));
        let temp = one_file(Value::Array(presets));
        read(temp.path(), Platform::Linux, |presets, _| {
            assert!(presets.named("p399").unwrap().is_ok());
            for name in ["doubling", "chain", "regex"] {
                assert!(presets.named(name).unwrap().is_err(), "{name}");
            }
            assert!(presets.usable().count() >= 1);
        });
        for text in [
            "[]",
            "5",
            r#"{"configurePresets": {}}"#,
            r#"{"configurePresets": [1, [], {}, {"name": 5}],
            "include": 5}"#,
        ] {
            write(temp.path(), "CMakePresets.json", text);
            read(temp.path(), Platform::Linux, |presets, _| {
                assert_eq!(presets.usable().count(), 0);
            });
        }
    }
}
