// SPDX-License-Identifier: Apache-2.0

//! How the developers of a CMake project configure it: with a configure preset
//! of the project, or with the `cmake.*` settings of VS Code's CMake Tools
//! extension.
//!
//! bhf's own configure of the project (`--probe-build`) takes the variables
//! they give, and so does its static reading of a `CMakeLists.txt`. What only
//! the developers' own build can use is left out: their compiler and other
//! tools, the directories they build into, and a toolchain file that is not
//! here or is for another system.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use harness_gen::compiler_family::{family_from_name, CompilerFamily};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::arguments::Arguments;
pub(crate) use super::presets::CacheVariable;
use super::presets::{cache_value, is_variable_name, Preset, Presets};
use super::tree::Tree;
use super::variables::Variables;
use super::workspace::{Folder, Workspace};
use super::{listed, texts, Host, Platform};
use crate::auto::jsonc::read_bounded;
use crate::auto::msbuild_import::{normalize_lexically, resolve_path, slash_text};
use crate::generate_harness::{cmake_sets_variable, split_command_line};

/// The environment variable that names the file `bhf auto` wrote the
/// configurations of the scanned tree to.
pub(crate) const CONFIGURATIONS_ENV: &str = "BHF_CMAKE_CONFIGURATIONS";
/// How many projects of one tree are looked at.
const MAX_PROJECTS: usize = 64;
/// How long the variables of one project may be together: they go on a command
/// line, which Windows allows 32 767 characters.
const MAX_LENGTH: usize = 16 * 1024;
/// The largest toolchain file that is looked into.
const MAX_TOOLCHAIN_BYTES: u64 = 256 * 1024;
/// The settings of the extension that say how to configure a project.
const SOURCE_DIRECTORY: &str = "cmake.sourceDirectory";
const SETTINGS: &str = "cmake.configureSettings";
const ARGUMENTS: &str = "cmake.configureArgs";
const ENVIRONMENTS: [&str; 2] = ["cmake.environment", "cmake.configureEnvironment"];
/// The cache variable that makes a build one for another system.
const SYSTEM_NAME: &str = "CMAKE_SYSTEM_NAME";
const BUILD_TYPE: &str = "CMAKE_BUILD_TYPE";
/// How the variables start that hold the compiler flags of one build type.
const TYPED_FLAGS: [&str; 2] = ["CMAKE_C_FLAGS_", "CMAKE_CXX_FLAGS_"];
const TOOLCHAIN_FILE: &str = "CMAKE_TOOLCHAIN_FILE";

/// How a CMake project is configured.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Configuration {
    /// The directory of the project's `CMakeLists.txt`.
    pub source_dir: PathBuf,
    /// Where this is written, as reports name it.
    pub origin: String,
    /// The cache variables, but for the compiler flags.
    pub variables: BTreeMap<String, CacheVariable>,
    /// `CMAKE_C_FLAGS` and `CMAKE_CXX_FLAGS`, in the spelling of GCC.
    pub c_flags: Vec<String>,
    pub cxx_flags: Vec<String>,
    pub environment: BTreeMap<String, String>,
    /// Whether the settings of the editor name the project.
    pub is_named: bool,
}

/// The configuration of the project that `dir` is part of.
pub(crate) fn configuration_of(dir: &Path) -> Option<Configuration> {
    let key = |path: &Path| {
        path.canonicalize()
            .unwrap_or_else(|_| normalize_lexically(path))
    };
    let dir = key(dir);
    let mut configurations = saved_configurations().into_iter();
    configurations.find(|configuration| dir.starts_with(key(&configuration.source_dir)))
}

/// The directory of the project the settings of the editor name, when it is the
/// only one.
pub(crate) fn named_project() -> Option<PathBuf> {
    let configurations = saved_configurations().into_iter();
    let mut named = configurations.filter(|configuration| configuration.is_named);
    let project = named.next()?;
    named.next().is_none().then_some(project.source_dir)
}

/// The configurations of this run.
fn saved_configurations() -> Vec<Configuration> {
    let file = std::env::var_os(CONFIGURATIONS_ENV);
    let text = file.and_then(|file| std::fs::read(file).ok());
    let configurations = text.and_then(|text| serde_json::from_slice(&text).ok());
    configurations.unwrap_or_default()
}

pub(super) fn save(file: &Path, configurations: &[Configuration]) -> anyhow::Result<()> {
    let text = serde_json::to_vec_pretty(configurations)?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, text).with_context(|| format!("write {}", file.display()))
}

/// How each CMake project in the tree is configured, for those that say.
/// `requested` names the preset to take in a project that has it; the names
/// of all presets are added to `known`.
pub(super) fn read(
    host: &Host,
    tree: &Tree,
    workspace: &Workspace,
    requested: Option<&str>,
    known: &mut BTreeSet<String>,
    notes: &mut Vec<String>,
) -> anyhow::Result<Vec<Configuration>> {
    let names = workspace.names();
    let mut projects: BTreeMap<PathBuf, Option<&Folder>> = BTreeMap::new();
    projects.extend(workspace.preset_dirs.iter().map(|dir| (dir.clone(), None)));
    for folder in &workspace.folders {
        for dir in source_dirs(host, tree, folder, &names, notes) {
            projects.entry(dir).or_default().get_or_insert(folder);
        }
    }
    projects.retain(|dir, _| is_project(tree, dir));
    let mut found: Vec<Configuration> = Vec::new();
    for (dir, folder) in projects.into_iter().take(MAX_PROJECTS) {
        // A project in another is built by it. The outer one comes first.
        if found.iter().any(|outer| dir.starts_with(&outer.source_dir)) {
            continue;
        }
        let setting = folder.and_then(|folder| folder.settings.get("cmake.useCMakePresets"));
        let presets = match setting.and_then(Value::as_str) {
            Some("never") => None,
            _ => Presets::read(host, tree, &dir, notes),
        };
        let preset = match presets {
            Some(presets) => {
                known.extend(presets.names());
                choose(tree, &dir, &presets, requested)?
            }
            None => None,
        };
        let (mut configuration, build_dir) = match (preset, folder) {
            (Some(preset), _) => from_preset(tree, &dir, preset),
            (None, Some(folder)) => (from_settings(host, tree, &dir, folder, &names, notes), None),
            (None, None) => continue,
        };
        configuration.is_named = folder.is_some();
        configuration.adapt(host, tree, build_dir.as_deref(), notes);
        if configuration.length() > MAX_LENGTH {
            notes.push(format!(
                "{}: sets more than a command line holds; not used",
                configuration.origin
            ));
        } else {
            found.push(configuration);
        }
    }
    Ok(found)
}

fn is_project(tree: &Tree, dir: &Path) -> bool {
    let file = dir.join("CMakeLists.txt");
    file.is_file() && tree.holds(&file)
}

/// The projects the settings of a `folder` are for.
fn source_dirs(
    host: &Host,
    tree: &Tree,
    folder: &Folder,
    names: &[(String, PathBuf)],
    notes: &mut Vec<String>,
) -> Vec<PathBuf> {
    let settings = &folder.settings;
    let [all, configure] = ENVIRONMENTS;
    let keys = [SOURCE_DIRECTORY, SETTINGS, ARGUMENTS, all, configure];
    if !keys.iter().any(|key| settings.contains_key(*key)) {
        return Vec::new();
    }
    let Some(named) = settings.get(SOURCE_DIRECTORY).map(texts) else {
        return vec![folder.root.clone()];
    };
    let variables = Variables::new(host, &folder.root, names, settings);
    let (mut dirs, mut missing) = (Vec::new(), Vec::new());
    for name in &named {
        let dir = variables.expand(name);
        match dir.map(|dir| resolve_path(&folder.root, &dir)) {
            Some(dir) if is_project(tree, &dir) => dirs.push(dir),
            _ => missing.push(name.as_str()),
        }
    }
    if !missing.is_empty() {
        notes.push(format!(
            "{}: {SOURCE_DIRECTORY} names what is no CMake project of the scanned tree: {}",
            origin(tree, folder),
            listed(missing.into_iter())
        ));
    }
    dirs
}

/// The file the settings of `folder` are in.
fn origin(tree: &Tree, folder: &Folder) -> String {
    let file = folder.settings_files.last();
    tree.display(file.unwrap_or(&folder.root))
}

/// The preset to configure the project in `source_dir` with: the `requested`
/// one if it has that, else the first for this host, else the first.
fn choose(
    tree: &Tree,
    source_dir: &Path,
    presets: &Presets,
    requested: Option<&str>,
) -> anyhow::Result<Option<Preset>> {
    let named = requested.and_then(|name| Some((name, presets.named(name)?)));
    if let Some((name, preset)) = named {
        let preset = preset.map_err(|reason| {
            let dir = tree.display(source_dir);
            anyhow::anyhow!("--vscode-config {name}: the CMake preset in {dir}: {reason}")
        })?;
        return Ok(Some(preset));
    }
    let mut first = None;
    for preset in presets.usable() {
        let build_dir = preset.binary_dir.as_deref();
        if toolchain(tree, source_dir, build_dir, &preset.variables).is_ok() {
            return Ok(Some(preset));
        }
        first.get_or_insert(preset);
    }
    Ok(first)
}

/// The toolchain file that `variables` name, or why bhf cannot build with
/// them. A relative path starts at the build directory, or else at the
/// project's.
fn toolchain(
    tree: &Tree,
    source_dir: &Path,
    build_dir: Option<&str>,
    variables: &BTreeMap<String, CacheVariable>,
) -> Result<Option<PathBuf>, String> {
    if let Some(system) = variables.get(SYSTEM_NAME) {
        return Err(format!("it is for {}", system.value));
    }
    let named = variables.get(TOOLCHAIN_FILE).map(|file| &file.value);
    let Some(named) = named.filter(|name| !name.is_empty()) else {
        return Ok(None);
    };
    let build_dir = build_dir.map(|dir| resolve_path(source_dir, dir));
    let bases = build_dir.as_deref().into_iter().chain([source_dir]);
    let mut files = bases.map(|base| resolve_path(base, named));
    let Some(file) = files.find(|file| file.is_file()) else {
        return Err(format!("its toolchain file {named} is not here"));
    };
    let text = match tree.holds(&file) {
        true => read_bounded(&file, MAX_TOOLCHAIN_BYTES).unwrap_or_default(),
        false => String::new(),
    };
    match cmake_sets_variable(&text, SYSTEM_NAME) {
        true => Err(format!(
            "its toolchain file {} is for another system",
            tree.display(&file)
        )),
        false => Ok(Some(file)),
    }
}

fn from_preset(tree: &Tree, source_dir: &Path, preset: Preset) -> (Configuration, Option<String>) {
    let configuration = Configuration {
        source_dir: source_dir.to_path_buf(),
        origin: format!("{} (preset {})", tree.display(&preset.file), preset.name),
        variables: preset.variables,
        environment: preset.environment,
        ..Configuration::default()
    };
    (configuration, preset.binary_dir)
}

/// The configuration the settings of `folder` give the project in
/// `source_dir`.
fn from_settings(
    host: &Host,
    tree: &Tree,
    source_dir: &Path,
    folder: &Folder,
    names: &[(String, PathBuf)],
    notes: &mut Vec<String>,
) -> Configuration {
    let mut variables = Variables::new(host, &folder.root, names, &folder.settings);
    variables.open_project(source_dir);
    let mut configuration = Configuration {
        source_dir: source_dir.to_path_buf(),
        origin: origin(tree, folder),
        ..Configuration::default()
    };
    let arguments = folder.settings.get(ARGUMENTS).map(texts);
    let arguments = definitions(&arguments.unwrap_or_default());
    let entries = |key: &str| folder.settings.get(key).and_then(Value::as_object);
    let settings = entries(SETTINGS).into_iter().flatten();
    let settings = settings.filter_map(|(name, value)| {
        let list = value.is_array().then(|| (None, texts(value).join(";")));
        let (kind, value) = list.or_else(|| cache_value(value))?;
        Some((name.clone(), kind, value))
    });
    for (name, kind, value) in arguments.into_iter().chain(settings) {
        if let Some(value) = variables.expand(&value).filter(|_| is_variable_name(&name)) {
            let variable = CacheVariable { kind, value };
            configuration.variables.insert(name, variable);
        }
    }
    for (name, value) in ENVIRONMENTS.iter().filter_map(|key| entries(key)).flatten() {
        let value = value.as_str().and_then(|value| variables.expand(value));
        if let Some(value) = value.filter(|_| is_variable_name(name)) {
            configuration.environment.insert(name.clone(), value);
        }
    }
    let unresolved = variables.unresolved();
    if !unresolved.is_empty() {
        notes.push(format!(
            "{}: left out the CMake variables built on names with no value here: {}",
            configuration.origin,
            listed(unresolved.iter().map(String::as_str))
        ));
    }
    configuration
}

/// The cache variables that `cmake` arguments define: `-DNAME[:TYPE]=VALUE`.
fn definitions(arguments: &[String]) -> Vec<(String, Option<String>, String)> {
    let mut found = Vec::new();
    let mut arguments = arguments.iter().map(String::as_str);
    while let Some(argument) = arguments.next() {
        let definition = match argument.strip_prefix("-D") {
            Some("") => arguments.next(),
            definition => definition,
        };
        let Some((name, value)) = definition.and_then(|text| text.split_once('=')) else {
            continue;
        };
        let (name, kind) = match name.split_once(':') {
            Some((name, kind)) => (name, Some(kind.to_owned())),
            None => (name, None),
        };
        found.push((name.to_owned(), kind, value.to_owned()));
    }
    found
}

impl Configuration {
    /// The arguments that give a `cmake` command line the cache variables. The
    /// project sees its build type, and no flags come with it: those of a
    /// release turn the assertions off, and bhf chooses the optimization.
    pub(crate) fn definitions(&self) -> Vec<String> {
        let variables = self.variables.iter();
        let definition = |(name, variable): (&String, &CacheVariable)| {
            let kind = variable.kind.iter().map(|kind| format!(":{kind}"));
            let kind: String = kind.collect();
            format!("-D{name}{kind}={}", variable.value)
        };
        let build_type = self.variables.get(BUILD_TYPE).into_iter();
        let without_flags = build_type.flat_map(|build_type| {
            let build_type = build_type.value.to_ascii_uppercase();
            TYPED_FLAGS.map(|flags| format!("-D{flags}{build_type}="))
        });
        variables.map(definition).chain(without_flags).collect()
    }

    /// How many variables it sets.
    pub(crate) fn count(&self) -> usize {
        let flags = [&self.c_flags, &self.cxx_flags];
        let flags = flags.iter().filter(|flags| !flags.is_empty());
        self.variables.len() + self.environment.len() + flags.count()
    }

    fn length(&self) -> usize {
        let definitions = self.definitions();
        let environment = self.environment.iter();
        let texts = [&definitions, &self.c_flags, &self.cxx_flags];
        texts.into_iter().flatten().map(String::len).sum::<usize>()
            + environment
                .map(|(name, value)| name.len() + value.len())
                .sum::<usize>()
    }

    /// Leave out what only the developers' own build can use.
    fn adapt(
        &mut self,
        host: &Host,
        tree: &Tree,
        build_dir: Option<&str>,
        notes: &mut Vec<String>,
    ) {
        let toolchain = toolchain(tree, &self.source_dir, build_dir, &self.variables);
        self.variables.remove(TOOLCHAIN_FILE);
        match toolchain {
            Ok(None) => {}
            Ok(Some(file)) => {
                let kind = Some("FILEPATH".to_owned());
                let value = slash_text(&file);
                let variable = CacheVariable { kind, value };
                self.variables.insert(TOOLCHAIN_FILE.to_owned(), variable);
            }
            Err(reason) => notes.push(format!(
                "{}: {reason}; bhf builds for this host without it",
                self.origin
            )),
        }
        self.c_flags = self.take_flags(host, tree, "C", "CFLAGS");
        self.cxx_flags = self.take_flags(host, tree, "CXX", "CXXFLAGS");
        // A NUL ends an argument.
        let is_text = |value: &str| !value.contains('\0');
        self.variables
            .retain(|name, variable| !is_left_out(name) && is_text(&variable.value));
        self.environment
            .retain(|name, value| !name.eq_ignore_ascii_case("PATH") && is_text(value));
    }

    /// The flags for `language` out of its cache variable, or else out of the
    /// environment `variable` that CMake would start with. bhf chooses the
    /// sanitizers, and a warning of its compiler is no error.
    fn take_flags(
        &mut self,
        host: &Host,
        tree: &Tree,
        language: &str,
        variable: &str,
    ) -> Vec<String> {
        const LEFT_OUT: [&str; 5] = ["-fsanitize", "-fno-sanitize", "-Werror", "-WX", "/WX"];
        let own = self.variables.remove(&format!("CMAKE_{language}_FLAGS"));
        let inherited = self.environment.remove(variable);
        let text = own.map(|own| own.value).or(inherited).unwrap_or_default();
        let words = split_command_line(&text);
        let compiler = self.variables.get(&format!("CMAKE_{language}_COMPILER"));
        let speaks_cl = match compiler {
            Some(compiler) => family_from_name(&compiler.value) == Some(CompilerFamily::Msvc),
            None => {
                let has_cl_option = words.iter().any(|word| word.starts_with('/'));
                host.platform == Platform::Windows && has_cl_option
            }
        };
        let mut flags = Arguments::read(tree, words, &self.source_dir, speaks_cl).options;
        flags.retain(|flag| !LEFT_OUT.iter().any(|start| flag.starts_with(start)));
        flags
    }
}

/// Whether bhf's own build does without the cache variable called `name`: it
/// uses its own tools and optimization, and makes instrumented static libraries
/// of objects that each come from one source, in a directory of its own.
fn is_left_out(name: &str) -> bool {
    const NAMES: [&str; 14] = [
        "BUILD_SHARED_LIBS",
        "BUILD_TESTING",
        "CMAKE_AR",
        "CMAKE_COMPILE_WARNING_AS_ERROR",
        "CMAKE_EXPORT_COMPILE_COMMANDS",
        "CMAKE_INTERPROCEDURAL_OPTIMIZATION",
        "CMAKE_LINKER",
        "CMAKE_MAKE_PROGRAM",
        "CMAKE_POSITION_INDEPENDENT_CODE",
        "CMAKE_RANLIB",
        SYSTEM_NAME,
        "CMAKE_SYSTEM_PROCESSOR",
        "CMAKE_UNITY_BUILD",
        "FETCHCONTENT_BASE_DIR",
    ];
    // `CMAKE_ARCHIVE_OUTPUT_DIRECTORY_DEBUG`, `EXECUTABLE_OUTPUT_PATH`, and
    // what projects call theirs.
    const OUTPUTS: [&str; 2] = ["OUTPUT_DIR", "OUTPUT_PATH"];
    const ENDINGS: [&str; 7] = [
        "_CLANG_TIDY",
        "_COMPILER",
        "_CPPCHECK",
        "_CPPLINT",
        "_INCLUDE_WHAT_YOU_USE",
        "_LAUNCHER",
        "_LINKER_FLAGS",
    ];
    let is_tool = ENDINGS.iter().any(|ending| name.ends_with(ending));
    NAMES.contains(&name)
        || OUTPUTS.iter().any(|output| name.contains(output))
        || TYPED_FLAGS.iter().any(|flags| name.starts_with(flags))
        || name.starts_with("CMAKE_") && is_tool
}

#[cfg(test)]
mod tests {
    use super::super::testing::write;
    use super::super::{workspace, Platform};
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;
    use harness_gen::build_safety::make_path;
    use serde_json::{json, Value};

    const PROJECT: &str = "cmake_minimum_required(VERSION 3.20)\n";

    struct Read {
        configurations: Vec<Configuration>,
        notes: Vec<String>,
    }

    fn read_with(root: &Path, platform: Platform, requested: Option<&str>) -> anyhow::Result<Read> {
        let host = Host {
            platform,
            env: &|name| (name == "SDK").then(|| "/opt/sdk".to_owned()),
        };
        let tree = Tree::new(root, &root.join("work"));
        let mut notes = Vec::new();
        let workspace = workspace::open(&tree, &mut notes);
        let known = &mut BTreeSet::new();
        let configurations = read(&host, &tree, &workspace, requested, known, &mut notes)?;
        Ok(Read {
            configurations,
            notes,
        })
    }

    fn read_on(platform: Platform, root: &Path) -> Read {
        read_with(root, platform, None).unwrap()
    }

    /// The configurations, a line each, with `root` written `ROOT`.
    fn lines(root: &Path, read: &Read) -> Vec<String> {
        let root = make_path(&normalize_lexically(root));
        let line = |configuration: &Configuration| {
            let mut line = format!("{} |", make_path(&configuration.source_dir));
            for (name, variable) in &configuration.variables {
                let kind = variable.kind.as_deref().unwrap_or("-");
                line.push_str(&format!(" {name}:{kind}={}", variable.value));
            }
            for (name, value) in &configuration.environment {
                line.push_str(&format!(" ${name}={value}"));
            }
            let flags = [&configuration.c_flags, &configuration.cxx_flags];
            for flags in flags.into_iter().filter(|flags| !flags.is_empty()) {
                line.push_str(&format!(" [{}]", flags.join(" ")));
            }
            line.replace(&root, "ROOT")
        };
        read.configurations.iter().map(line).collect()
    }

    fn presets(presets: Value) -> String {
        json!({"version": 6, "configurePresets": presets}).to_string()
    }

    /// The first preset that is for this host is taken, without the tools of
    /// the developers and what bhf decides itself.
    #[test]
    fn a_project_is_configured_with_its_first_preset_for_this_host() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let of = |name: &str| json!({"WHICH": name});
        write(root, "CMakeLists.txt", PROJECT);
        write(
            root,
            "cmake/arm.cmake",
            "# for the board\nset ( CMAKE_SYSTEM_NAME\n Generic )\n",
        );
        write(
            root,
            "cmake/own.cmake",
            "# set(CMAKE_SYSTEM_NAME Generic)\n",
        );
        let all = json!([
            {"name": "msvc", "generator": "Visual Studio 17 2022", "cacheVariables": of("msvc")},
            {"name": "arm", "toolchainFile": "cmake/arm.cmake", "cacheVariables": of("arm")},
            {"name": "ndk", "toolchainFile": "$env{NDK}/android.cmake", "cacheVariables": of("ndk")},
            {"name": "ios", "cacheVariables": {"CMAKE_SYSTEM_NAME": "iOS", "WHICH": "ios"}},
            {"name": "own", "toolchainFile": "../cmake/own.cmake", "binaryDir": "${sourceDir}/out",
             "environment": {"MODE": "x", "PATH": "/nowhere"},
             "cacheVariables": {
                "WHICH": "own", "LIMIT": {"type": "STRING", "value": "4"}, "WIDE": true,
                "CMAKE_C_COMPILER": "gcc-99", "CMAKE_CXX_COMPILER_LAUNCHER": "ccache",
                "CMAKE_CXX_CLANG_TIDY": "clang-tidy", "CMAKE_COMPILE_WARNING_AS_ERROR": true,
                "BUILD_SHARED_LIBS": true, "CMAKE_EXE_LINKER_FLAGS": "-fuse-ld=mold",
                "CMAKE_C_FLAGS": "-Wall -Werror -DNAME='a b' -D X=1 -fsanitize=thread",
                "CMAKE_CXX_FLAGS": "-fno-exceptions"
             }},
            {"name": "last", "cacheVariables": of("last")},
        ]);
        write(root, "CMakePresets.json", &presets(all.clone()));
        let read = read_on(Platform::Linux, root);
        assert_eq!(
            lines(root, &read),
            [
                "ROOT | CMAKE_TOOLCHAIN_FILE:FILEPATH=ROOT/cmake/own.cmake LIMIT:STRING=4 \
              WHICH:-=own WIDE:BOOL=TRUE $MODE=x [-Wall -DNAME=a b -DX=1] [-fno-exceptions]"
            ]
        );
        assert_eq!(
            read.configurations[0].origin,
            "CMakePresets.json (preset own)"
        );
        assert!(read.notes.is_empty(), "{:?}", read.notes);
        assert!(!read.configurations[0].is_named, "a library may have some");

        // With none for this host, the first one still says how the project is
        // built.
        write(
            root,
            "CMakePresets.json",
            &presets(json!(all.as_array().unwrap()[..4])),
        );
        let read = read_on(Platform::Linux, root);
        assert_eq!(lines(root, &read), ["ROOT | WHICH:-=arm"]);
        assert!(
            read.notes[0].contains("cmake/arm.cmake"),
            "{:?}",
            read.notes
        );
        let line = |name| lines(root, &read_with(root, Platform::Linux, Some(name)).unwrap());
        assert_eq!(line("ndk"), ["ROOT | WHICH:-=ndk"]);
        assert_eq!(line("ios"), ["ROOT | WHICH:-=ios"]);
        let error = read_with(root, Platform::Linux, Some("msvc"))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("Visual Studio 17 2022"),
            "{error}"
        );
        assert_eq!(
            lines(root, &read_on(Platform::Windows, root)),
            ["ROOT | WHICH:-=msvc"]
        );
    }

    #[test]
    fn the_flags_of_a_windows_preset_are_read_as_cl_reads_them() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "CMakeLists.txt", PROJECT);
        let flags = |compiler: Value| {
            let flags = "/DWIN32 /D _WINDOWS /EHsc /WX";
            let variables = json!({"CMAKE_C_FLAGS": flags, "CMAKE_C_COMPILER": compiler});
            let preset = json!([{"name": "p", "cacheVariables": variables}]);
            write(root, "CMakePresets.json", &presets(preset));
            read_on(Platform::Windows, root)
                .configurations
                .remove(0)
                .c_flags
        };
        for compiler in [
            json!("cl.exe"),
            json!("C:/LLVM/bin/clang-cl.exe"),
            Value::Null,
        ] {
            let flags = flags(compiler.clone());
            assert!(
                flags.starts_with(&["-DWIN32".to_owned(), "-D_WINDOWS".to_owned()]),
                "{flags:?}"
            );
            assert!(!flags.iter().any(|flag| flag.contains("WX")), "{flags:?}");
        }
    }

    #[test]
    fn the_settings_of_the_extension_configure_the_project_they_name() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "code/lib/CMakeLists.txt", PROJECT);
        write(root, "other/CMakeLists.txt", PROJECT);
        write(
            root,
            ".vscode/settings.json",
            r#"{
                "cmake.sourceDirectory": ["${workspaceFolder}/code/lib", "none", "../up"],
                "cmake.configureSettings": {
                    "ON": true, "COUNT": 3, "TEXT": "a;${env:SDK}", "LIST": ["x", "y"],
                    "TYPED": {"type": "PATH", "value": "${sourceDirectory}/p"},
                    "NAME": "${workspaceRootFolderName}", "KIT": "${buildKit}", "BOTH": "settings",
                },
                "cmake.configureArgs": [
                    "-DBOTH=args", "-DARG:STRING=1=2", "-D", "APART=1", "-Wno-dev", "-G", "Ninja", "-DBAD",
                ],
                "cmake.environment": {"A": "all", "B": "all"},
                "cmake.configureEnvironment": {"B": "${workspaceFolder}"},
            }"#,
        );
        let read = read_on(Platform::Linux, root);
        let name = root.file_name().unwrap().to_string_lossy();
        assert_eq!(
            lines(root, &read),
            [format!(
                "ROOT/code/lib | APART:-=1 ARG:STRING=1=2 BOTH:-=settings COUNT:-=3 LIST:-=x;y \
                 NAME:-={name} ON:BOOL=TRUE TEXT:-=a;/opt/sdk TYPED:PATH=ROOT/code/lib/p \
                 $A=all $B=ROOT"
            )]
        );
        assert_eq!(read.configurations[0].origin, ".vscode/settings.json");
        assert!(read.configurations[0].is_named);
        assert_eq!(read.notes.len(), 2, "{:?}", read.notes);
        assert!(read.notes[0].contains("none, ../up"), "{:?}", read.notes);
        assert!(read.notes[1].contains("${buildKit}"), "{:?}", read.notes);
    }

    /// The extension leaves its settings alone in a project with presets,
    /// unless it is told not to use those. Here they serve when no preset is
    /// for this host.
    #[test]
    fn presets_go_before_the_settings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "CMakeLists.txt", PROJECT);
        for (setting, generator, expected) in [
            ("auto", "Ninja", "preset"),
            ("always", "Ninja", "preset"),
            ("never", "Ninja", "settings"),
            ("auto", "NMake Makefiles", "settings"),
        ] {
            let preset = json!([
                {"name": "p", "generator": generator, "cacheVariables": {"X": "preset"}}
            ]);
            write(root, "CMakePresets.json", &presets(preset));
            let settings = json!({
                "cmake.useCMakePresets": setting, "cmake.configureSettings": {"X": "settings"}
            });
            write(root, ".vscode/settings.json", &settings.to_string());
            let read = read_on(Platform::Linux, root);
            assert_eq!(
                lines(root, &read),
                [format!("ROOT | X:-={expected}")],
                "{setting} {generator}"
            );
            assert!(read.configurations[0].is_named);
        }
    }

    /// A project in another is built by it, with its variables.
    #[test]
    fn a_project_in_a_configured_one_takes_part_in_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let one = |name: &str| presets(json!([{"name": name, "cacheVariables": {"X": name}}]));
        for dir in ["a", "a/vendor/lib", "b", "b/lib", "c"] {
            write(root, &format!("{dir}/CMakeLists.txt"), PROJECT);
            write(root, &format!("{dir}/CMakePresets.json"), &one("p"));
        }
        write(root, "b/CMakePresets.json", &presets(json!([])));
        write(root, "no-project/CMakePresets.json", &one("p"));
        let read = read_on(Platform::Linux, root);
        assert_eq!(
            lines(root, &read),
            ["ROOT/a | X:-=p", "ROOT/b/lib | X:-=p", "ROOT/c | X:-=p"]
        );
    }

    /// A library the developers built is not replaced with one of bhf's, and an
    /// assertion that fails is a finding.
    #[test]
    fn a_preset_moves_no_output_and_turns_no_assertion_off() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "CMakeLists.txt", PROJECT);
        let all = json!([{"name": "p", "cacheVariables": {
            "CMAKE_ARCHIVE_OUTPUT_DIRECTORY": "${sourceDir}/lib",
            "CMAKE_LIBRARY_OUTPUT_DIRECTORY_RELEASE": "${sourceDir}/lib",
            "CMAKE_PDB_OUTPUT_DIRECTORY": "${sourceDir}/lib",
            "LIBRARY_OUTPUT_PATH": "lib", "EXECUTABLE_OUTPUT_PATH": "bin",
            "COVERAGE_OUTPUT_DIR": "cov", "FETCHCONTENT_BASE_DIR": "${sourceDir}/deps",
            "CMAKE_BUILD_TYPE": "RelWithDebInfo", "CMAKE_C_FLAGS": "-Wall",
            "CMAKE_C_FLAGS_RELWITHDEBINFO": "-O3 -DNDEBUG -flto",
            "CMAKE_CXX_FLAGS_RELEASE": "-O3 -DNDEBUG"
        }}]);
        write(root, "CMakePresets.json", &presets(all));
        let read = read_on(Platform::Linux, root);
        assert_eq!(
            lines(root, &read),
            ["ROOT | CMAKE_BUILD_TYPE:-=RelWithDebInfo [-Wall]"]
        );
        assert_eq!(
            read.configurations[0].definitions(),
            [
                "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
                "-DCMAKE_C_FLAGS_RELWITHDEBINFO=",
                "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO="
            ]
        );
    }

    /// The variables of a project go on one command line.
    #[test]
    fn a_configuration_too_long_for_a_command_line_is_left_out() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "CMakeLists.txt", PROJECT);
        let variables: BTreeMap<String, String> = (0..100)
            .map(|index| (format!("V{index}"), "x".repeat(1000)))
            .collect();
        let all = json!([{"name": "p", "cacheVariables": variables}]);
        write(root, "CMakePresets.json", &presets(all));
        let read = read_on(Platform::Linux, root);
        assert!(read.configurations.is_empty());
        assert!(read.notes[0].contains("command line"), "{:?}", read.notes);
        let odd = json!([{"name": "p", "cacheVariables": {"NUL": "a\u{0}b", "OK": "1"}}]);
        write(root, "CMakePresets.json", &presets(odd));
        assert_eq!(
            lines(root, &read_on(Platform::Linux, root)),
            ["ROOT | OK:-=1"]
        );
    }
}
