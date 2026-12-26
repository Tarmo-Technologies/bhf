// SPDX-License-Identifier: Apache-2.0

//! What the C/C++ extension's settings say about the sources of a folder: one
//! configuration of `.vscode/c_cpp_properties.json`, and the
//! `C_Cpp.default.*` setting for each field that is missing there or is
//! `${default}`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use harness_gen::build_safety::{harness_cxx_standard, is_compile_flag_usable};
use harness_gen::compiler_family::{driver_base_name, family_from_name, CompilerFamily};
use serde_json::Value;

use super::arguments::Arguments;
use super::flags::is_cpp;
use super::headers::{is_compilers_own, system_dirs};
use super::tree::{is_wildcard, Tree};
use super::variables::Variables;
use super::workspace::{self, Folder, FolderSettings};
use super::{cut, listed, texts, Host, Platform, SHOWN_NAME};
use crate::auto::msbuild_import::resolve_path;
use crate::auto::source_macros::is_defined_by_compiler;
use crate::generate_harness::{defined_macro, split_command_line};

const DEFAULT_PREFIX: &str = "C_Cpp.default.";
/// The fields this import reads.
const FIELDS: [&str; 8] = [
    "includePath",
    "defines",
    "forcedInclude",
    "cStandard",
    "cppStandard",
    "compilerPath",
    "compilerArgs",
    "compileCommands",
];
/// How many entries of one field are read, and how many bytes they may have
/// together. A Makefile hands the shell a command as one argument, which may
/// have no more on Linux.
const MAX_ENTRIES: usize = 10_000;
const MAX_TEXT: usize = 128 * 1024;
/// How many include directories one configuration may name.
const MAX_INCLUDE_DIRS: usize = 256;
/// How many headers that go before every source.
const MAX_FORCED_INCLUDES: usize = 64;
/// How many compile databases.
const MAX_DATABASES: usize = 16;
/// The years of the C++ standards, old to new, with the names compilers knew
/// them by before.
const CPP_YEARS: [&str; 14] = [
    "98", "03", "0x", "11", "1y", "14", "1z", "17", "2a", "20", "2b", "23", "2c", "26",
];

/// The settings of one folder, with every reference replaced.
#[derive(Debug, Default)]
pub(super) struct Properties {
    /// Where they come from, as reports name it.
    pub origin: String,
    /// The names of all configurations of the folder.
    pub configurations: Vec<String>,
    /// Whether they are made for another system, and were not asked for.
    pub is_foreign: bool,
    pub include_dirs: Vec<PathBuf>,
    /// Directories that count with all those below them (`/**`).
    pub recursive_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub forced_includes: Vec<String>,
    pub c_standard: Option<String>,
    /// The C++ standard, when it is newer than the one of a harness.
    pub cpp_standard: Option<String>,
    /// Compiler options in the GCC spelling.
    pub compiler_args: Vec<String>,
    /// Compile databases, whose rows go before the other fields.
    pub compile_commands: Vec<PathBuf>,
    /// What of them could not be used.
    pub notes: Vec<String>,
}

impl Properties {
    /// The settings of `folder`, or `None` when it has none for C and C++.
    /// `requested` names the configuration to take where a folder has it.
    pub(super) fn read(
        host: &Host,
        tree: &Tree,
        folder: &Folder,
        folders: &[(String, PathBuf)],
        requested: Option<&str>,
        notes: &mut Vec<String>,
    ) -> Option<Self> {
        let file = folder.file("c_cpp_properties.json");
        let document = workspace::read(tree, &file, |_| true, notes).unwrap_or_default();
        let configurations = document["configurations"].as_array();
        let configurations = configurations.map(Vec::as_slice).unwrap_or_default();
        let chosen = choose(configurations, requested, host.platform);
        let fields = Fields {
            configuration: chosen.unwrap_or(&Value::Null),
            settings: &folder.settings,
        };
        if FIELDS.iter().all(|key| fields.value(key).is_none()) {
            return None;
        }
        let name = chosen.map(name_of).unwrap_or_default();
        let shown = cut(name, SHOWN_NAME);
        let origin = match (chosen, folder.settings_files.last()) {
            (None, Some(settings)) => tree.display(settings),
            _ => format!("{} (configuration {shown})", tree.display(&file)),
        };
        let made_for = chosen.and_then(platform_of).unwrap_or(host.platform);
        let mut variables = Variables::new(host, &folder.root, folders, &folder.settings);
        variables.define(&document["env"]);
        let mut properties = Self {
            origin,
            configurations: configurations
                .iter()
                .map(|configuration| name_of(configuration).to_owned())
                .collect(),
            is_foreign: made_for != host.platform && requested != Some(name),
            ..Self::default()
        };
        if properties.is_foreign {
            properties.note(&format!(
                "made for another system; there is no configuration for {}",
                host.platform.configuration_name()
            ));
        }
        properties.fill(host, tree, &folder.root, &fields, &variables);
        let sdk = fields.text("windowsSdkVersion");
        let sdk = sdk.and_then(|text| variables.expand(text));
        let sdk = sdk.unwrap_or_default();
        if let Some(used) = other_sdk(host, &sdk) {
            properties.note(&format!(
                "is for Windows SDK {sdk}, and this run builds with {used} (it takes the other \
                 when bhf starts in a shell that `vcvarsall.bat x64 {sdk}` has set up)"
            ));
        }
        let unresolved = variables.unresolved();
        if variables.is_exhausted() {
            properties.note(
                "its variables stand for too much to work out; what is built on some of them is \
                 left out",
            );
        } else if !unresolved.is_empty() {
            properties.note(&format!(
                "left out what is built on names with no value here: {} (${{env:NAME}} is an \
                 environment variable: set it, or add the paths with --extra-include)",
                listed(unresolved.iter().map(String::as_str))
            ));
        }
        Some(properties)
    }

    /// Say that something could not be used as it is written.
    fn note(&mut self, text: &str) {
        self.notes.push(format!("{}: {text}", self.origin));
    }

    /// The language standard for `source`; none for a `.h`, which may be of
    /// either language.
    pub(super) fn standard_for(&self, source: &Path) -> Option<&String> {
        match is_cpp(source)? {
            false => self.c_standard.as_ref(),
            true => self.cpp_standard.as_ref(),
        }
    }

    fn fill(
        &mut self,
        host: &Host,
        tree: &Tree,
        root: &Path,
        fields: &Fields,
        variables: &Variables,
    ) {
        let mut lists = Lists {
            fields,
            variables,
            platform: host.platform,
            notes: Vec::new(),
        };
        let text = |key: &str| fields.text(key).and_then(|text| variables.expand(text));
        // A folder without the setting is searched as a whole, as it is in
        // the editor.
        let entries = match fields.value("includePath") {
            Some(_) => lists.paths("includePath", MAX_ENTRIES),
            None => vec!["**".to_owned()],
        };
        self.set_include_path(&entries, host, tree, root);
        self.forced_includes = lists.paths("forcedInclude", MAX_FORCED_INCLUDES);
        self.c_standard = text("cStandard").as_deref().and_then(c_dialect);
        let cpp_standard = text("cppStandard").as_deref().and_then(cpp_dialect);
        self.cpp_standard = cpp_standard.filter(|standard| raises_cpp_standard(standard));
        let (compiler, mut args) = split_compiler_path(&text("compilerPath").unwrap_or_default());
        args.splice(0..0, lists.texts("compilerArgs", MAX_ENTRIES));
        let msvc_mode = || text("intelliSenseMode").is_some_and(|mode| mode.contains("msvc"));
        let speaks_cl = match compiler.is_empty() {
            true => msvc_mode(),
            false => family_from_name(&compiler) == Some(CompilerFamily::Msvc),
        };
        let args = Arguments::read(tree, args, root, speaks_cl);
        let defines = lists.texts("defines", MAX_ENTRIES);
        self.compiler_args = args.options;
        self.compiler_args
            .retain(|arg| match arg.strip_prefix("-std=") {
                Some(standard) => !standard.contains("++") || raises_cpp_standard(standard),
                None => true,
            });
        let databases = lists.paths("compileCommands", MAX_DATABASES);
        for text in lists.notes {
            self.note(&text);
        }
        self.set_defines(defines, args.left_out);
        for path in databases {
            let path = resolve_path(root, &path);
            if path.is_file() && tree.holds(&path) {
                self.compile_commands.push(path);
            } else {
                self.note(&format!(
                    "compileCommands names {}, which is not a file of the scanned tree",
                    tree.display(&path)
                ));
            }
        }
    }

    /// Take the macros that the `entries` define, and say which do not name one
    /// or cannot be given in a Makefile, which are the compiler's to define, and
    /// which compiler arguments were `left_out`.
    fn set_defines(&mut self, entries: Vec<String>, left_out: Vec<String>) {
        let (mut dropped, mut own) = (Vec::new(), Vec::new());
        for entry in entries.iter().filter(|entry| !entry.trim().is_empty()) {
            let define = definition(entry);
            match define.filter(|define| is_compile_flag_usable(&format!("-D{define}"))) {
                Some(define) if is_compilers_own_macro(defined_macro(&define)) => {
                    own.push(defined_macro(&define).to_owned());
                }
                Some(define) => self.defines.push(define),
                None => dropped.push(entry),
            }
        }
        if !own.is_empty() {
            self.note(&format!(
                "left to the compiler, which defines them by itself: {}",
                listed(own.iter().map(String::as_str))
            ));
        }
        dropped.extend(&left_out);
        if !dropped.is_empty() {
            self.note(&format!(
                "left out what a harness build cannot take: {}",
                listed(dropped.into_iter().map(String::as_str))
            ));
        }
    }

    fn set_include_path(&mut self, entries: &[String], host: &Host, tree: &Tree, root: &Path) {
        let system = system_dirs(host);
        let mut missing = Vec::new();
        for entry in entries {
            let entry = entry.trim().replace('\\', "/");
            let (base, recursive) = split_wildcard(&entry);
            let path = resolve_path(root, base);
            let mut dirs = if is_wildcard(base) {
                tree.glob(&path, host.platform == Platform::Windows)
            } else {
                vec![path]
            };
            dirs.retain(|dir| dir.is_dir());
            if dirs.is_empty() {
                missing.push(entry);
                continue;
            }
            dirs.retain(|dir| !is_compilers_own(dir) && (recursive || !system.contains(dir)));
            for dir in dirs {
                if !recursive && !holds_c_library(&dir) {
                    push_new(&mut self.include_dirs, dir);
                } else if tree.root().starts_with(&dir) && tree.root() != dir {
                    self.note(&format!(
                        "{entry} holds more than the scanned tree; only the tree is searched"
                    ));
                    push_new(&mut self.recursive_dirs, tree.root().to_path_buf());
                } else {
                    push_new(&mut self.recursive_dirs, dir);
                }
            }
        }
        if !missing.is_empty() {
            self.note(&format!(
                "no such include directory here: {}",
                listed(missing.iter().map(String::as_str))
            ));
        }
        let include_dirs = keep_first(&mut self.include_dirs, MAX_INCLUDE_DIRS);
        let recursive_dirs = keep_first(&mut self.recursive_dirs, MAX_INCLUDE_DIRS);
        for kept in include_dirs.into_iter().chain(recursive_dirs) {
            self.note(&too_many("includePath", kept));
        }
    }
}

/// The Windows SDK of the environment, which the harnesses are built with, when
/// it is another than `wanted`.
fn other_sdk(host: &Host, wanted: &str) -> Option<String> {
    if host.platform != Platform::Windows || wanted.is_empty() {
        return None;
    }
    // The scripts of Visual Studio end the version with a backslash.
    let bare = |version: &str| version.trim_end_matches('\\').to_owned();
    let used = bare(&(host.env)("WindowsSDKVersion")?);
    (used != bare(wanted)).then_some(used)
}

/// Whether `dir` holds the headers of a C library. A harness is linked with that
/// of the system, whose headers go first; what only the other one has is
/// searched for, as in a directory that ends in `/**`.
fn holds_c_library(dir: &Path) -> bool {
    let headers = ["stdio.h", "stdlib.h", "string.h"];
    headers.iter().all(|header| dir.join(header).is_file())
}

/// Whether the macro `name` tells one compiler from another, or what its types
/// are, and so is the compiler's own to define. The `__has_include` family is in
/// no list of its macros.
fn is_compilers_own_macro(name: &str) -> bool {
    name.starts_with("__has_") || (name.starts_with("__") && is_defined_by_compiler(name))
}

/// Cut `list` to its first `limit` items, and to [`MAX_TEXT`]. Returns how many
/// are left when it was longer.
fn keep_first<T: AsRef<OsStr>>(list: &mut Vec<T>, limit: usize) -> Option<usize> {
    let mut text = 0;
    let fits = |item: &&T| {
        text += item.as_ref().len();
        text <= MAX_TEXT
    };
    let kept = list.iter().take(limit).take_while(fits).count();
    let is_cut = kept < list.len();
    list.truncate(kept);
    is_cut.then_some(kept)
}

/// What there is to say of the field `key` when only the first `kept` of its
/// entries are read.
fn too_many(key: &str, kept: usize) -> String {
    format!("{key} names too many; the first {kept} are taken")
}

/// Add `dir`, if there is none like it. One more than are taken is added, to
/// tell that there are more.
fn push_new(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if dirs.len() <= MAX_INCLUDE_DIRS && !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

/// Reads the fields that are lists, as far as they are read.
struct Lists<'a> {
    fields: &'a Fields<'a>,
    variables: &'a Variables<'a>,
    platform: Platform,
    /// What there is to say of those that are longer.
    notes: Vec<String>,
}

impl Lists<'_> {
    /// The first `limit` entries of the field `key`.
    fn texts(&mut self, key: &str, limit: usize) -> Vec<String> {
        let entries = self.fields.list(key);
        let texts = self.variables.expand_list(&entries);
        self.first(key, limit, texts.take(limit + 1).collect())
    }

    /// The first `limit` paths of the field `key`, of which an entry may hold
    /// several.
    fn paths(&mut self, key: &str, limit: usize) -> Vec<String> {
        let entries = self.fields.list(key);
        let entries = self.variables.expand_list(&entries);
        let paths = entries.flat_map(|entry| split_path_list(&entry, self.platform));
        self.first(key, limit, paths.take(limit + 1).collect())
    }

    fn first(&mut self, key: &str, limit: usize, mut list: Vec<String>) -> Vec<String> {
        let kept = keep_first(&mut list, limit);
        self.notes.extend(kept.map(|kept| too_many(key, kept)));
        list
    }
}

/// The fields of a configuration, over the settings that stand in for them.
struct Fields<'a> {
    configuration: &'a Value,
    settings: &'a FolderSettings,
}

impl<'a> Fields<'a> {
    fn default(&self, key: &str) -> Option<&'a Value> {
        self.settings
            .get(&format!("{DEFAULT_PREFIX}{key}"))
            .filter(|value| !value.is_null())
    }

    fn value(&self, key: &str) -> Option<&'a Value> {
        self.configuration
            .get(key)
            .filter(|value| !value.is_null() && value.as_str() != Some("${default}"))
            .or_else(|| self.default(key))
    }

    fn text(&self, key: &str) -> Option<&'a str> {
        self.value(key)?.as_str()
    }

    fn list(&self, key: &str) -> Vec<String> {
        let is_default = |text: &String| text == "${default}";
        let mut default = self.default(key).map(texts).unwrap_or_default();
        default.retain(|text| !is_default(text));
        let mut list = Vec::new();
        for text in self.value(key).map(texts).unwrap_or_default() {
            match is_default(&text) {
                // A second one would only name the same again.
                true => list.append(&mut default),
                false => list.push(text),
            }
        }
        list
    }
}

/// The configuration named `requested`, else the one the extension selects on
/// `platform`: the one with the platform's name, else the last. One made for
/// the platform goes before one made for another.
fn choose<'v>(
    configurations: &'v [Value],
    requested: Option<&str>,
    platform: Platform,
) -> Option<&'v Value> {
    let named = |name: &str| configurations.iter().find(|c| name_of(c) == name);
    requested
        .and_then(named)
        .or_else(|| named(platform.configuration_name()))
        .or_else(|| {
            let mut configurations = configurations.iter();
            configurations.rfind(|c| platform_of(c) == Some(platform))
        })
        .or(configurations.last())
}

fn name_of(configuration: &Value) -> &str {
    configuration["name"].as_str().unwrap_or_default()
}

/// The system a configuration is for, by its name or its IntelliSense mode
/// (`windows-msvc-x64`, or `msvc-x64` in older files).
fn platform_of(configuration: &Value) -> Option<Platform> {
    let mode = configuration["intelliSenseMode"]
        .as_str()
        .unwrap_or_default();
    let all = [Platform::Windows, Platform::Linux, Platform::Mac];
    all.into_iter()
        .find(|platform| name_of(configuration) == platform.configuration_name())
        .or_else(|| all.into_iter().find(|p| mode.starts_with(p.mode_prefix())))
        .or_else(|| mode.starts_with("msvc-").then_some(Platform::Windows))
}

/// The entries of a path that may be a list, as `${env:INCLUDE}` is. A colon
/// separates them except on Windows, and is no separator in `C:/include`.
fn split_path_list(text: &str, platform: Platform) -> Vec<String> {
    let has_drive = |part: &str| {
        let bytes = part.trim().as_bytes();
        bytes.len() > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
    };
    let parts = text.split(';').flat_map(|part| {
        if platform == Platform::Windows || has_drive(part) {
            vec![part]
        } else {
            part.split(':').collect()
        }
    });
    parts
        .filter(|part| !part.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

/// An include path entry without the wildcard at its end, and whether that is
/// `**`: `include/*` is `include` itself.
fn split_wildcard(entry: &str) -> (&str, bool) {
    let without = |wildcard: &str| {
        let base = entry.strip_suffix(wildcard)?;
        (base.is_empty() || base.ends_with('/')).then_some(base)
    };
    match (without("**"), without("*")) {
        (Some(base), _) => (base, true),
        (None, Some(base)) => (base, false),
        (None, None) => (entry, false),
    }
}

/// The compiler of a `compilerPath`, which may be a command line, and the
/// arguments it gives.
fn split_compiler_path(text: &str) -> (String, Vec<String>) {
    let text = text.trim();
    // `C:/Program Files/LLVM/bin/clang-cl.exe` holds a space and no argument.
    if driver_base_name(text).is_some() || !text.contains([' ', '"', '\'']) {
        return (text.to_owned(), Vec::new());
    }
    let mut words = split_command_line(text).into_iter();
    (words.next().unwrap_or_default(), words.collect())
}

/// What a `-D` option says for an entry of `defines`, or `None` for one that
/// names no macro. `NAME VALUE` counts as after `#define`: a compiler would
/// define `NAME` as `VALUE 1`.
fn definition(entry: &str) -> Option<String> {
    let entry = entry.trim();
    let is_name = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut name_end = entry.find(|ch| !is_name(ch)).unwrap_or(entry.len());
    if name_end == 0 || entry.starts_with(|ch: char| ch.is_ascii_digit()) {
        return None;
    }
    if entry[name_end..].starts_with('(') {
        name_end += entry[name_end..].find(')')? + 1;
    }
    let (name, rest) = entry.split_at(name_end);
    if rest.is_empty() || rest.starts_with('=') {
        return Some(entry.to_owned());
    }
    let value = rest.trim_start();
    let is_apart = value.len() < rest.len();
    let value = value.strip_prefix('=').map_or(value, str::trim_start);
    is_apart.then(|| format!("{name}={value}"))
}

/// Whether a C++ `standard` is newer than the one a harness is built in first.
/// An older one that the settings name, as the editor writes it into each new
/// configuration, need not be that of the build, and code that needs a newer
/// one would not compile. A harness that does not compile is tried in the older
/// standards as well.
fn raises_cpp_standard(standard: &str) -> bool {
    let age = |standard: &str| CPP_YEARS.iter().position(|year| standard.ends_with(year));
    age(standard) > age(&harness_cxx_standard(None))
}

/// The `-std=` value for a `cStandard`: always the GNU dialect, as a strict one
/// hides the POSIX functions, which the editor's setting does not mean to.
fn c_dialect(standard: &str) -> Option<String> {
    let year = standard
        .strip_prefix("gnu")
        .or_else(|| standard.strip_prefix('c'))?;
    Some(match year {
        "89" | "90" | "99" | "11" | "17" => format!("gnu{year}"),
        "18" => "gnu17".to_owned(),
        // Compilers of the time before the standard was named know only this.
        "23" => "gnu2x".to_owned(),
        _ => return None,
    })
}

/// The `-std=` value for a `cppStandard`.
fn cpp_dialect(standard: &str) -> Option<String> {
    let (family, year) = standard.split_once("++")?;
    let year = match year {
        "98" | "03" | "11" | "14" | "17" | "20" => year,
        "23" => "2b",
        "26" => "2c",
        _ => return None,
    };
    matches!(family, "c" | "gnu").then(|| format!("{family}++{year}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;
    use serde_json::json;

    fn env(name: &str) -> Option<String> {
        let value = match name {
            "SDK_ROOT" => "sdk",
            "WindowsSDKVersion" => "10.0.22621.0\\",
            _ => return None,
        };
        Some(value.to_owned())
    }

    /// The settings a folder with these files has on `platform`, and the notes.
    fn read(
        root: &Path,
        platform: Platform,
        properties: Option<&str>,
        settings: Value,
        requested: Option<&str>,
    ) -> (Option<Properties>, Vec<String>) {
        let vscode = root.join(".vscode");
        std::fs::create_dir_all(&vscode).unwrap();
        if let Some(text) = properties {
            std::fs::write(vscode.join("c_cpp_properties.json"), text).unwrap();
        }
        let folder = Folder {
            root: normalize_lexically(root),
            settings: settings.into(),
            settings_files: vec![vscode.join("settings.json")],
            ..Folder::default()
        };
        let host = Host {
            platform,
            env: &env,
        };
        let tree = Tree::new(root, Path::new("/nowhere"));
        let mut notes = Vec::new();
        let properties = Properties::read(&host, &tree, &folder, &[], requested, &mut notes);
        notes.extend(
            properties
                .iter()
                .flat_map(|properties| properties.notes.clone()),
        );
        (properties, notes)
    }

    fn dirs(root: &Path, dirs: &[PathBuf]) -> Vec<String> {
        let root = normalize_lexically(root);
        dirs.iter()
            .map(|dir| {
                let relative = dir.strip_prefix(&root).unwrap_or(dir);
                relative.to_string_lossy().replace('\\', "/")
            })
            .collect()
    }

    #[test]
    fn long_lists_are_cut() {
        let temp = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..30_000).map(|index| format!("N{index}")).collect();
        let settings = json!({
            "C_Cpp.default.includePath": [],
            "C_Cpp.default.defines": names,
            "C_Cpp.default.forcedInclude": names,
            "C_Cpp.default.compilerArgs": names.iter().map(|name| format!("-f{name}")).collect::<Vec<_>>(),
        });
        let (properties, notes) = read(temp.path(), Platform::Linux, None, settings, None);
        let properties = properties.unwrap();
        assert_eq!(properties.defines.len(), MAX_ENTRIES);
        assert_eq!(properties.compiler_args.len(), MAX_ENTRIES);
        assert_eq!(properties.forced_includes.len(), MAX_FORCED_INCLUDES);
        assert_eq!(notes.len(), 3);
        assert!(notes.iter().all(|note| note.contains(" names too many; ")));
    }

    /// A reference to a list costs a few bytes, and stands for all of it.
    #[test]
    fn a_list_that_is_named_many_times_is_cut() {
        let temp = tempfile::tempdir().unwrap();
        let list: Vec<String> = (0..2_000).map(|index| format!("-DN{index}")).collect();
        let macros: Vec<&str> = list.iter().map(|option| &option[2..]).collect();
        let document = json!({
            "env": {"macros": macros, "paths": list.join(";")},
            "configurations": [{
                "name": "Linux",
                "includePath": vec!["${paths}"; 1_000],
                "defines": vec!["${macros}"; 1_000],
                "forcedInclude": vec!["${paths}"; 1_000],
                "compilerArgs": vec!["${default}"; 1_000],
            }]
        });
        let settings = json!({"C_Cpp.default.compilerArgs": list});
        let file = document.to_string();
        let (properties, notes) = read(temp.path(), Platform::Linux, Some(&file), settings, None);
        let properties = properties.unwrap();
        assert_eq!(properties.compiler_args, list);
        assert_eq!(properties.defines.len(), MAX_ENTRIES);
        assert_eq!(properties.forced_includes.len(), MAX_FORCED_INCLUDES);
        let cut = notes
            .iter()
            .filter(|note| note.contains(" names too many; "));
        assert_eq!(cut.count(), 3, "{notes:?}");
    }

    /// The values of one configuration may ask for more work than all else.
    #[test]
    fn variables_that_are_too_much_work_are_left_out() {
        let temp = tempfile::tempdir().unwrap();
        let mut items = vec!["a"; 4_000];
        items.push("${env:NO_SUCH}");
        let document = json!({
            "env": {"list": items},
            "configurations": [{
                "name": "Linux", "includePath": [], "defines": vec!["A${list}"; 1_000],
            }]
        });
        let file = document.to_string();
        let (properties, notes) = read(temp.path(), Platform::Linux, Some(&file), json!({}), None);
        assert!(properties.unwrap().defines.is_empty());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("too much to work out"), "{notes:?}");
    }

    #[test]
    fn a_configuration_is_read_with_its_defaults() {
        let temp = tempfile::tempdir().unwrap();
        for dir in [
            "inc",
            "sdk/include",
            "libs/a/api",
            "libs/b/api",
            "from_default",
        ] {
            std::fs::create_dir_all(temp.path().join(dir)).unwrap();
        }
        let (properties, notes) = read(
            temp.path(),
            Platform::Linux,
            Some(
                r#"{
                    "env": {"mine": ["inc", "${workspaceFolder}/sdk/include"]},
                    "configurations": [{
                        "name": "Linux",
                        "includePath": [
                            "${mine}", "${default}", "libs/*/api", "${env:NO_SUCH}/x",
                            "gone", "${workspaceFolder}/**", "/usr/include", "inc/*",
                        ],
                        "defines": ["A=1", "TEXT=\"a b\"", "${default}", "BAD=$(id)"],
                        "forcedInclude": ["${workspaceFolder}/inc/pre.h"],
                        "cStandard": "c11",
                        "cppStandard": "${default}",
                        "compilerPath": "/opt/gcc/bin/gcc -m32",
                        "compilerArgs": ["-fshort-enums", "@args"],
                    }],
                    "version": 4,
                }"#,
            ),
            json!({
                "C_Cpp.default.includePath": ["from_default"],
                "C_Cpp.default.defines": ["D"],
                "C_Cpp.default.cppStandard": "c++23",
            }),
            None,
        );
        let properties = properties.unwrap();
        assert_eq!(
            dirs(temp.path(), &properties.include_dirs),
            [
                "inc",
                "sdk/include",
                "from_default",
                "libs/a/api",
                "libs/b/api"
            ]
        );
        assert_eq!(dirs(temp.path(), &properties.recursive_dirs), [""]);
        assert_eq!(properties.defines, ["A=1", "TEXT=\"a b\"", "D"]);
        assert_eq!(properties.c_standard.as_deref(), Some("gnu11"));
        assert_eq!(properties.cpp_standard.as_deref(), Some("c++2b"));
        assert_eq!(properties.compiler_args, ["-fshort-enums", "-m32"]);
        assert!(properties.origin.ends_with("(configuration Linux)"));
        assert_eq!(notes.len(), 3, "{notes:?}");
        // Another system has no `/usr/include`.
        let missing = ["gone", "/usr/include"].into_iter();
        let missing: Vec<&str> = missing.filter(|dir| !Path::new(dir).is_dir()).collect();
        let missing = format!("here: {}", missing.join(", "));
        assert!(
            notes.iter().any(|note| note.ends_with(&missing)),
            "{notes:?}"
        );
        assert!(notes.iter().any(|note| note.contains("BAD=$(id), @args")));
        assert!(notes.iter().any(|note| note.contains("${env:NO_SUCH}")));
    }

    /// For a compiler, `-DSIZE 480` defines `SIZE` as `480 1`, and an entry
    /// that names no macro is an error in every source.
    #[test]
    fn a_macro_is_defined_as_its_entry_reads() {
        let temp = tempfile::tempdir().unwrap();
        for (entry, define) in [
            ("SIZE 480", Some("SIZE=480")),
            ("SIZE\t480", Some("SIZE=480")),
            ("SIZE = 480", Some("SIZE=480")),
            (" SIZE ", Some("SIZE")),
            ("_t1=a b", Some("_t1=a b")),
            ("EMPTY=", Some("EMPTY=")),
            ("add(a, b)=((a) + (b))", Some("add(a, b)=((a) + (b))")),
            ("add(a, b) ((a) + (b))", Some("add(a, b)=((a) + (b))")),
            ("-DSIZE", None),
            ("1SIZE", None),
            ("SIZE-1", None),
            ("{{SIZE}}", None),
            ("add(a", None),
        ] {
            let settings = json!({"C_Cpp.default.defines": ["A", entry, "", "Z"]});
            let (properties, notes) = read(temp.path(), Platform::Linux, None, settings, None);
            let defines = properties.unwrap().defines;
            let expected = ["A"].into_iter().chain(define).chain(["Z"]);
            assert_eq!(defines, expected.collect::<Vec<_>>(), "{entry}");
            let named = notes.iter().filter(|note| note.ends_with(entry)).count();
            assert_eq!(named, usize::from(define.is_none()), "{entry}: {notes:?}");
        }
    }

    /// Tools for microcontrollers write all macros of their compiler into the
    /// settings. Those that the compiler of a harness defines too have another
    /// value there, and `size_t` or the headers of the system hang on it.
    #[test]
    fn what_the_compiler_defines_by_itself_is_left_to_it() {
        let temp = tempfile::tempdir().unwrap();
        let settings = json!({"C_Cpp.default.defines": [
            "__SIZE_TYPE__=unsigned int", "__has_include(STR)=__has_include__(STR)", "F_CPU=16000000L",
            "__cplusplus=201103L", "__KERNEL__", "__SAM3X8E__", "_GNU_SOURCE", "__INT_MAX__ 32767",
        ]});
        let (properties, notes) = read(temp.path(), Platform::Linux, None, settings, None);
        assert_eq!(
            properties.unwrap().defines,
            [
                "F_CPU=16000000L",
                "__KERNEL__",
                "__SAM3X8E__",
                "_GNU_SOURCE"
            ]
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        let named = "__SIZE_TYPE__, __has_include, __cplusplus, __INT_MAX__";
        assert!(notes[0].ends_with(named), "{notes:?}");
    }

    /// The editor writes a `cppStandard` into every new configuration, and the
    /// standard a harness is built in first is newer than most.
    #[test]
    fn the_settings_do_not_lower_the_cpp_standard() {
        let temp = tempfile::tempdir().unwrap();
        for (standard, arg, expected) in [
            ("gnu++17", "-std=c++14", ""),
            ("c++20", "-std=gnu++20", ""),
            ("gnu++23", "-std=c++26", "gnu++2b -std=c++26"),
            ("c++98", "-std=c11", " -std=c11"),
        ] {
            let settings = json!({
                "C_Cpp.default.cppStandard": standard, "C_Cpp.default.compilerArgs": [arg, "-DA"],
            });
            let (properties, _) = read(temp.path(), Platform::Linux, None, settings, None);
            let properties = properties.unwrap();
            let own = properties.cpp_standard.unwrap_or_default();
            let all = [&[own], &properties.compiler_args[..]].concat();
            assert_eq!(all.join(" "), format!("{expected} -DA"), "{standard} {arg}");
        }
    }

    /// The names are those of the extension's `getConfigIndexForPlatform`,
    /// which takes the last configuration when none has the system's name.
    #[test]
    fn the_configuration_of_the_system_is_chosen() {
        let temp = tempfile::tempdir().unwrap();
        let file = r#"{"configurations": [
            {"name": "msvc", "intelliSenseMode": "windows-msvc-x64", "defines": ["W"]},
            {"name": "Linux", "defines": ["L"]},
            {"name": "arm", "defines": ["ARM"]}
        ]}"#;
        let define = |platform: Platform, file: &str, requested: Option<&str>| {
            let (properties, notes) = read(temp.path(), platform, Some(file), json!({}), requested);
            (properties.unwrap().defines.concat(), notes.len())
        };
        let row = |define: &str, notes: usize| (define.to_owned(), notes);
        assert_eq!(define(Platform::Linux, file, None), row("L", 0));
        assert_eq!(define(Platform::Windows, file, None), row("W", 0));
        assert_eq!(define(Platform::Mac, file, None), row("ARM", 0));
        assert_eq!(define(Platform::Linux, file, Some("arm")), row("ARM", 0));
        assert_eq!(define(Platform::Linux, file, Some("no")), row("L", 0));
        assert_eq!(define(Platform::Linux, file, Some("msvc")), row("W", 0));
        // The only one there is, made elsewhere, is taken and named.
        let win32 = r#"{"configurations": [{"name": "Win32", "defines": ["W"]}]}"#;
        assert_eq!(define(Platform::Linux, win32, None), row("W", 1));
    }

    /// On Windows the options are cl's, by the compiler or by the mode.
    #[test]
    fn cl_options_are_spelled_for_the_harness_build() {
        let temp = tempfile::tempdir().unwrap();
        for compiler in [
            r#""compilerPath": "C:\\Program Files\\VS\\bin\\cl.exe""#,
            r#""intelliSenseMode": "windows-msvc-x64""#,
        ] {
            let file = format!(
                r#"{{"configurations": [{{
                    "name": "Win32", {compiler},
                    "compilerArgs": ["/DWIDE", "/std:c++latest", "/Zp1"]
                }}]}}"#
            );
            let (properties, _) =
                read(temp.path(), Platform::Windows, Some(&file), json!({}), None);
            let args = properties.unwrap().compiler_args;
            assert!(args.contains(&"-DWIDE".to_owned()), "{args:?}");
            assert!(args.contains(&"-std=c++2b".to_owned()), "{args:?}");
            assert!(!args.iter().any(|arg| arg.starts_with('/')), "{args:?}");
        }
    }

    /// The harnesses are built with the SDK of the environment, so one that the
    /// settings name is only spoken of.
    #[test]
    fn another_windows_sdk_than_the_one_in_use_is_named() {
        let temp = tempfile::tempdir().unwrap();
        for (platform, wanted, is_named) in [
            (Platform::Windows, "10.0.17134.0", true),
            (Platform::Windows, "10.0.22621.0", false),
            (Platform::Windows, "${env:WindowsSDKVersion}", false),
            (Platform::Windows, "", false),
            (Platform::Linux, "10.0.17134.0", false),
        ] {
            let settings = json!({
                "C_Cpp.default.windowsSdkVersion": wanted, "C_Cpp.default.defines": ["D"]
            });
            let (_, notes) = read(temp.path(), platform, None, settings, None);
            let names_both = |note: &String| note.contains(wanted) && note.contains("10.0.22621.0");
            assert_eq!(notes.len(), usize::from(is_named), "{notes:?}");
            assert!(notes.iter().all(names_both), "{notes:?}");
        }
    }

    /// Settings without a properties file are read; settings of other tools,
    /// and a properties file that says nothing, are not.
    #[test]
    fn settings_alone_describe_a_folder() {
        let temp = tempfile::tempdir().unwrap();
        let settings = json!({"C_Cpp.default.defines": ["ONLY"], "editor.tabSize": 4});
        let (properties, _) = read(temp.path(), Platform::Linux, None, settings, None);
        let properties = properties.unwrap();
        assert_eq!(properties.defines, ["ONLY"]);
        assert_eq!(dirs(temp.path(), &properties.recursive_dirs), [""]);
        assert!(properties.origin.ends_with("settings.json"));
        let other = json!({"editor.tabSize": 4, "C_Cpp.errorSquiggles": "disabled"});
        assert!(read(temp.path(), Platform::Linux, None, other, None)
            .0
            .is_none());
        let empty = Some(r#"{"configurations": [{"name": "Linux"}]}"#);
        assert!(read(temp.path(), Platform::Linux, empty, json!({}), None)
            .0
            .is_none());
    }

    /// Hostile documents are read without a panic.
    #[test]
    fn values_of_the_wrong_type_are_passed_over() {
        let temp = tempfile::tempdir().unwrap();
        for file in [
            "[]",
            "null",
            r#"{"configurations": {}}"#,
            r#"{"configurations": [1, null, "x"]}"#,
            r#"{"env": [], "configurations": [{"name": 5, "defines": {"a": 1}, "includePath": 3,
                "compilerPath": [], "cStandard": "c", "compilerArgs": [null, 2], "forcedInclude": ""}]}"#,
        ] {
            let (properties, _) = read(temp.path(), Platform::Linux, Some(file), json!({}), None);
            let properties = properties.unwrap_or_default();
            assert!(properties.defines.is_empty(), "{file}");
            assert!(properties.include_dirs.is_empty(), "{file}");
        }
    }

    #[test]
    fn a_wildcard_at_the_end_is_not_part_of_the_directory() {
        for (entry, base, recursive) in [
            ("a/**", "a/", true),
            ("**", "", true),
            ("a/*", "a/", false),
            ("a/lib*", "a/lib*", false),
            ("a/b", "a/b", false),
        ] {
            assert_eq!(split_wildcard(entry), (base, recursive), "{entry}");
        }
    }

    /// A folder may name a directory next to the tree, and not search the
    /// whole disk.
    #[test]
    fn an_include_path_around_the_tree_searches_only_the_tree() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        std::fs::create_dir_all(temp.path().join("sdk")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let settings = json!({"C_Cpp.default.includePath": ["../sdk/**", "../**", "/**"]});
        let (properties, notes) = read(&root, Platform::Linux, None, settings, None);
        let above = normalize_lexically(temp.path());
        assert_eq!(
            properties.unwrap().recursive_dirs,
            [above.join("sdk"), above.join("tree")]
        );
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    #[test]
    fn path_lists_split_as_on_the_system_they_were_written_for() {
        let split = split_path_list;
        assert_eq!(split("/a:/b;c", Platform::Linux), ["/a", "/b", "c"]);
        assert_eq!(split("C:/a;D:\\b", Platform::Linux), ["C:/a", "D:\\b"]);
        assert_eq!(split("C:\\a;x:y", Platform::Windows), ["C:\\a", "x:y"]);
    }

    #[test]
    fn standards_are_spelled_for_the_compilers() {
        for (standard, dialect) in [
            ("c17", Some("gnu17")),
            ("gnu99", Some("gnu99")),
            ("c23", Some("gnu2x")),
            ("c++17", None),
            ("$(id)", None),
        ] {
            assert_eq!(c_dialect(standard).as_deref(), dialect, "{standard}");
        }
        for (standard, dialect) in [
            ("c++17", Some("c++17")),
            ("gnu++23", Some("gnu++2b")),
            ("c++26", Some("c++2c")),
            ("c11", None),
            ("x++11", None),
        ] {
            assert_eq!(cpp_dialect(standard).as_deref(), dialect, "{standard}");
        }
    }
}
