// SPDX-License-Identifier: Apache-2.0

//! What the C/C++ extension's settings say about the sources of a folder: one
//! configuration of `.vscode/c_cpp_properties.json`, and the
//! `C_Cpp.default.*` setting for each field that is missing there or is
//! `${default}`.

use std::path::{Path, PathBuf};

use harness_gen::build_safety::is_compile_flag_usable;
use harness_gen::compiler_family::{driver_base_name, family_from_name, CompilerFamily};
use serde_json::{Map, Value};

use super::arguments::Arguments;
use super::flags::is_cpp;
use super::headers::{is_compilers_own, system_dirs};
use super::tree::{is_wildcard, Tree};
use super::variables::Variables;
use super::workspace::{self, Folder};
use super::{listed, texts, Host, Platform};
use crate::auto::msbuild_import::resolve_path;
use crate::generate_harness::split_command_line;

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
/// How many include directories one configuration may name.
const MAX_INCLUDE_DIRS: usize = 256;
/// How many macros, and how many compiler arguments.
const MAX_FLAGS: usize = 10_000;
/// How many headers that go before every source.
const MAX_FORCED_INCLUDES: usize = 64;
/// How many compile databases.
const MAX_DATABASES: usize = 16;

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
        let document = workspace::read(tree, &file, &[""], notes).unwrap_or_default();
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
        let origin = match (chosen, folder.settings_files.last()) {
            (None, Some(settings)) => tree.display(settings),
            _ => format!("{} (configuration {name})", tree.display(&file)),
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
        if !unresolved.is_empty() {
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
        let list = |key: &str| variables.expand_list(&fields.list(key));
        let text = |key: &str| fields.text(key).and_then(|text| variables.expand(text));
        // A folder without the setting is searched as a whole, as it is in
        // the editor.
        let entries = match fields.value("includePath") {
            Some(_) => list("includePath"),
            None => vec!["**".to_owned()],
        };
        self.set_include_path(&entries, host, tree, root);
        let paths = |key: &str| -> Vec<String> {
            let entries = list(key);
            let entries = entries.iter();
            entries
                .flat_map(|entry| split_path_list(entry, host.platform))
                .collect()
        };
        self.forced_includes = paths("forcedInclude");
        self.c_standard = text("cStandard").as_deref().and_then(c_dialect);
        self.cpp_standard = text("cppStandard").as_deref().and_then(cpp_dialect);
        let (compiler, mut args) = split_compiler_path(&text("compilerPath").unwrap_or_default());
        args.splice(0..0, list("compilerArgs"));
        let msvc_mode = || text("intelliSenseMode").is_some_and(|mode| mode.contains("msvc"));
        let speaks_cl = match compiler.is_empty() {
            true => msvc_mode(),
            false => family_from_name(&compiler) == Some(CompilerFamily::Msvc),
        };
        let args = Arguments::read(tree, args, root, speaks_cl);
        self.defines = list("defines");
        self.compiler_args = args.options;
        let mut databases = paths("compileCommands");
        let cut = [
            keep_first(
                &mut self.forced_includes,
                MAX_FORCED_INCLUDES,
                "forced includes",
            ),
            keep_first(&mut self.defines, MAX_FLAGS, "macros"),
            keep_first(&mut self.compiler_args, MAX_FLAGS, "compiler arguments"),
            keep_first(&mut databases, MAX_DATABASES, "compile databases"),
        ];
        for text in cut.iter().flatten() {
            self.note(text);
        }
        self.drop_unusable_defines(args.left_out);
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

    /// Leave out the macros no Makefile can hold, and say so of them and of
    /// the compiler arguments that were `left_out`.
    fn drop_unusable_defines(&mut self, left_out: Vec<String>) {
        let mut dropped = Vec::new();
        self.defines.retain(|define| {
            let is_usable = is_compile_flag_usable(&format!("-D{define}"));
            if !is_usable {
                dropped.push(define.clone());
            }
            is_usable
        });
        dropped.extend(left_out);
        if !dropped.is_empty() {
            self.note(&format!(
                "left out what a harness Makefile cannot hold, or no file of the tree gives: {}",
                listed(dropped.iter().map(String::as_str))
            ));
        }
    }

    fn set_include_path(&mut self, entries: &[String], host: &Host, tree: &Tree, root: &Path) {
        let system = system_dirs(host);
        let mut missing = Vec::new();
        for entry in entries
            .iter()
            .flat_map(|entry| split_path_list(entry, host.platform))
        {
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
            dirs.retain(|dir| !is_compilers_own(dir));
            for dir in dirs {
                if !recursive {
                    if !system.contains(&dir) {
                        push_new(&mut self.include_dirs, dir);
                    }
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
        let cut = keep_first(
            &mut self.include_dirs,
            MAX_INCLUDE_DIRS,
            "include directories",
        );
        if let Some(text) = cut {
            self.note(&text);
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

/// Cut `list` to its first `limit` items. Returns what there is to say of it
/// when it was longer.
fn keep_first<T>(list: &mut Vec<T>, limit: usize, what: &str) -> Option<String> {
    let count = list.len();
    list.truncate(limit);
    (count > limit).then(|| format!("names {count} {what}; the first {limit} are taken"))
}

fn push_new(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

/// The fields of a configuration, over the settings that stand in for them.
struct Fields<'a> {
    configuration: &'a Value,
    settings: &'a Map<String, Value>,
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
        let own = self.value(key).map(texts).unwrap_or_default();
        let mut list = Vec::new();
        for text in own {
            if text == "${default}" {
                let default = self.default(key).map(texts).unwrap_or_default();
                list.extend(default.into_iter().filter(|text| text != "${default}"));
            } else {
                list.push(text);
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
            settings: settings.as_object().unwrap().clone(),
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
        assert_eq!(properties.defines.len(), MAX_FLAGS);
        assert_eq!(properties.compiler_args.len(), MAX_FLAGS);
        assert_eq!(properties.forced_includes.len(), MAX_FORCED_INCLUDES);
        assert_eq!(notes.len(), 3);
        assert!(notes[0].contains("names 30000 "));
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
                "C_Cpp.default.cppStandard": "c++20",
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
        assert_eq!(properties.cpp_standard.as_deref(), Some("c++20"));
        assert_eq!(properties.compiler_args, ["-fshort-enums", "-m32"]);
        assert!(properties.origin.ends_with("(configuration Linux)"));
        assert_eq!(notes.len(), 3, "{notes:?}");
        assert!(notes.iter().any(|note| note.ends_with("here: gone")));
        assert!(notes.iter().any(|note| note.contains("BAD=$(id), @args")));
        assert!(notes.iter().any(|note| note.contains("${env:NO_SUCH}")));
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
                    "compilerArgs": ["/DWIDE", "/std:c++17", "/Zp1"]
                }}]}}"#
            );
            let (properties, _) =
                read(temp.path(), Platform::Windows, Some(&file), json!({}), None);
            let args = properties.unwrap().compiler_args;
            assert!(args.contains(&"-DWIDE".to_owned()), "{args:?}");
            assert!(args.contains(&"-std=c++17".to_owned()), "{args:?}");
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
