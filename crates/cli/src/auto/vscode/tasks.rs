// SPDX-License-Identifier: Apache-2.0

//! The compile commands in `.vscode/tasks.json`.
//!
//! A task that runs a compiler is how the sources it names are built, with
//! the include directories and macros they need. Tasks are read and not run. A
//! command for `${file}`, whatever source is open in the editor, is one for
//! each source: a tree of programs of one file each.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use harness_gen::compiler_family::{driver_from_name, CompilerFamily};
use serde_json::Value;

use super::arguments::Arguments;
use super::flags::{fits, is_cpp};
use super::shell::{Shell, Token};
use super::tree::{is_wildcard, Tree};
use super::variables::Variables;
use super::workspace::{self, Folder};
use super::{listed, texts, Host, Platform};
use crate::auto::msbuild_import::{resolve_path, slash_text};
use crate::generate_harness::{
    compile_command_leaf, is_c_or_cpp_translation_unit, is_compiler_launcher_leaf,
};

/// How many tasks of one file are read.
const MAX_TASKS: usize = 500;
/// How many bytes the command lines of all sources may have together, with
/// [`COMMAND_WORK`] for each.
const MAX_WORK: usize = if cfg!(test) { 1 << 22 } else { 1 << 28 };
const COMMAND_WORK: usize = 1_000;
/// How many bytes of environment variables one command line may take in.
const MAX_ENVIRONMENT: usize = 1 << 20;

/// The commands that compile the sources of a workspace.
#[derive(Default)]
pub(super) struct Commands {
    folds_case: bool,
    by_source: BTreeMap<String, (PathBuf, Rc<Compile>)>,
}

/// One run of a compiler.
#[derive(Debug)]
pub(super) struct Compile {
    pub directory: PathBuf,
    /// The libraries it links, as `name.lib`.
    pub libraries: Vec<String>,
    /// Whether it names its sources and nothing of it had to be left out, so
    /// that it says all there is to say of them.
    pub is_complete: bool,
    /// Whether the task is written for another system.
    pub is_foreign: bool,
    /// The task, as reports name it.
    pub origin: String,
    options: Vec<String>,
    files: Vec<String>,
    is_cpp: bool,
    left_out: Vec<String>,
}

impl Compile {
    pub(super) fn flags_for(&self, source: &Path) -> Vec<String> {
        let options = self.options.iter();
        options.filter(|flag| fits(flag, source)).cloned().collect()
    }

    fn size(&self) -> usize {
        self.options.iter().map(String::len).sum()
    }
}

impl Commands {
    /// Read the tasks of `folders`, whose names and roots are `names`, for the
    /// `sources` of the tree.
    pub(super) fn read(
        host: &Host,
        tree: &Tree,
        folders: &[Folder],
        names: &[(String, PathBuf)],
        sources: &[PathBuf],
        notes: &mut Vec<String>,
    ) -> Self {
        let mut commands = Self {
            folds_case: host.platform == Platform::Windows,
            by_source: BTreeMap::new(),
        };
        let mut files: Vec<TaskFile> = folders
            .iter()
            .filter_map(|folder| TaskFile::read(host, tree, folder, names, notes))
            .collect();
        // The tasks of the folder nearest to a source go before others.
        files.sort_by_key(|file| Reverse(file.root.components().count()));
        let mut search = Search {
            tree,
            folds_case: commands.folds_case,
            globs: HashMap::new(),
            work_left: MAX_WORK,
            not_tried: 0,
            missing: BTreeMap::new(),
            left_out: BTreeMap::new(),
        };
        for file in &files {
            for task in file.tasks.iter().filter(|task| !task.takes_open_file) {
                for compile in search.compiles(host, file, task) {
                    commands.add_named(&Rc::new(compile), &mut search);
                }
            }
        }
        for file in &mut files {
            commands.add_open(host, file, sources, &mut search);
        }
        search.report(notes);
        commands
    }

    /// The command for `source`, which is then no longer among them.
    pub(super) fn take(&mut self, source: &Path) -> Option<Rc<Compile>> {
        let (_, compile) = self.by_source.remove(&self.key(source))?;
        Some(compile)
    }

    /// The commands not taken, by source.
    pub(super) fn rest(self) -> impl Iterator<Item = (PathBuf, Rc<Compile>)> {
        self.by_source.into_values()
    }

    fn key(&self, source: &Path) -> String {
        let key = slash_text(source);
        match self.folds_case {
            true => key.to_lowercase(),
            false => key,
        }
    }

    /// Take `compile` for the sources it names that have no command yet.
    fn add_named(&mut self, compile: &Rc<Compile>, search: &mut Search) {
        for operand in &compile.files {
            let sources = search.sources(&compile.directory, operand);
            if sources.is_empty() && may_name_sources(operand) {
                search.miss(&compile.origin, operand);
            }
            for source in sources.iter() {
                let entry = self.by_source.entry(self.key(source));
                entry.or_insert_with(|| (source.clone(), compile.clone()));
            }
        }
    }

    /// Find the commands of the `sources` below the folder of `file` that have
    /// none yet, among the tasks for the file that is open.
    fn add_open(
        &mut self,
        host: &Host,
        file: &mut TaskFile,
        sources: &[PathBuf],
        search: &mut Search,
    ) {
        if !file.tasks.iter().any(|task| task.takes_open_file) {
            return;
        }
        for source in sources {
            let key = self.key(source);
            if !is_c_or_cpp_translation_unit(source)
                || !source.starts_with(file.root)
                || self.by_source.contains_key(&key)
                || !search.tree.holds(source)
            {
                continue;
            }
            if search.work_left == 0 || file.variables.is_exhausted() {
                search.not_tried += 1;
                continue;
            }
            file.variables.open_file(source);
            if let Some(compile) = search.compile_of_open(host, file, source) {
                self.by_source
                    .insert(key, (source.clone(), Rc::new(compile)));
            }
        }
    }
}

/// Whether an operand that names no source should have.
fn may_name_sources(operand: &str) -> bool {
    is_wildcard(operand) || is_c_or_cpp_translation_unit(Path::new(operand))
}

/// Works out command lines and finds the sources they name.
struct Search<'a> {
    tree: &'a Tree,
    folds_case: bool,
    /// The sources each pattern names.
    globs: HashMap<PathBuf, Rc<[PathBuf]>>,
    /// What is left of [`MAX_WORK`].
    work_left: usize,
    /// How many sources came after it was used up.
    not_tried: usize,
    /// The sources that are not there, by where they are named.
    missing: BTreeMap<String, BTreeSet<String>>,
    /// The words of commands that could not be used.
    left_out: BTreeMap<String, BTreeSet<String>>,
}

impl Search<'_> {
    /// The runs of a compiler `task` makes.
    fn compiles(&mut self, host: &Host, file: &TaskFile, task: &Task) -> Vec<Compile> {
        let tokens = task.tokens(host, &file.variables);
        let compiles = task.compiles(self.tree, file, &tokens);
        let text: usize = tokens.iter().map(Token::len).sum();
        let options: usize = compiles.iter().map(Compile::size).sum();
        self.work_left = self.work_left.saturating_sub(COMMAND_WORK + text + options);
        for compile in &compiles {
            if !compile.left_out.is_empty() {
                let left_out = self.left_out.entry(compile.origin.clone()).or_default();
                left_out.extend(compile.left_out.iter().cloned());
            }
        }
        compiles
    }

    /// The command that compiles `source` when it is the file that is open.
    /// A C compiler takes C++ as well, but a task for C++ goes first.
    fn compile_of_open(&mut self, host: &Host, file: &TaskFile, source: &Path) -> Option<Compile> {
        let mut second_choice = None;
        for task in file.tasks.iter().filter(|task| task.takes_open_file) {
            for compile in self.compiles(host, file, task) {
                let is_for_source = is_cpp(source) == Some(compile.is_cpp);
                if compile.is_cpp && !is_for_source {
                    continue;
                }
                let names_source = compile.files.iter().any(|operand| {
                    let sources = self.sources(&compile.directory, operand);
                    sources.iter().any(|named| named == source)
                });
                if names_source && is_for_source {
                    return Some(compile);
                }
                if names_source && second_choice.is_none() {
                    second_choice = Some(compile);
                }
            }
        }
        second_choice
    }

    /// The sources of the tree `operand` names in a command run in
    /// `directory`.
    fn sources(&mut self, directory: &Path, operand: &str) -> Rc<[PathBuf]> {
        let tree = self.tree;
        let path = resolve_path(directory, operand);
        if !path.starts_with(tree.root()) {
            return Rc::default();
        }
        let is_source = |path: &PathBuf| {
            is_c_or_cpp_translation_unit(path) && path.is_file() && tree.holds(path)
        };
        if !is_wildcard(operand) {
            return Some(path).filter(is_source).into_iter().collect();
        }
        let folds_case = self.folds_case;
        let found = self.globs.entry(path).or_insert_with_key(|pattern| {
            let paths = tree.glob(pattern, folds_case).into_iter();
            paths.filter(is_source).collect()
        });
        found.clone()
    }

    fn miss(&mut self, origin: &str, source: &str) {
        let missing = self.missing.entry(origin.to_owned()).or_default();
        missing.insert(source.to_owned());
    }

    /// Say what could not be used.
    fn report(self, notes: &mut Vec<String>) {
        for (origin, sources) in self.missing {
            notes.push(format!(
                "{origin}: no such sources in the scanned tree: {}",
                listed(sources.iter().map(String::as_str))
            ));
        }
        if self.not_tried > 0 {
            notes.push(format!(
                "the VS Code tasks for the open file have command lines so long that they are \
                 not applied to {} sources",
                self.not_tried
            ));
        }
        for (origin, words) in self.left_out {
            notes.push(format!(
                "{origin}: left out {} (nothing is run, and no file out of the tree is read; \
                 --extra-include adds an include directory)",
                listed(words.iter().map(String::as_str))
            ));
        }
    }
}

/// The tasks of one folder.
struct TaskFile<'a> {
    root: &'a Path,
    variables: Variables<'a>,
    tasks: Vec<Task>,
}

struct Task {
    origin: String,
    /// Whether it is the one the editor's build command runs.
    is_default: bool,
    /// Whether its command names the file that is open in the editor.
    takes_open_file: bool,
    is_foreign: bool,
    /// The shell the command line is written for; none when the command is
    /// started without one.
    shell: Option<Shell>,
    command: Text,
    args: Vec<Text>,
    directory: String,
    env: BTreeMap<String, String>,
}

/// A command or an argument.
#[derive(Default)]
struct Text {
    value: String,
    quoting: Option<Quoting>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quoting {
    /// The shell takes the text as it is.
    Literal,
    /// The shell still replaces variables.
    Weak,
}

impl<'a> TaskFile<'a> {
    fn read(
        host: &'a Host<'a>,
        tree: &Tree,
        folder: &'a Folder,
        names: &'a [(String, PathBuf)],
        notes: &mut Vec<String>,
    ) -> Option<Self> {
        let file = folder.file("tasks.json");
        let document = workspace::read(tree, &file, &["cppbuild"], notes)?;
        let mut variables = Variables::new(host, &folder.root, names, &folder.settings);
        variables.define_inputs(&document["inputs"]);
        // A file of an old version is a task itself.
        let tasks: Vec<&Value> = match document["tasks"].as_array() {
            Some(tasks) => tasks.iter().collect(),
            None => vec![&document],
        };
        if tasks.len() > MAX_TASKS {
            notes.push(format!(
                "{}: has {} tasks; the first {MAX_TASKS} are read",
                tree.display(&file),
                tasks.len()
            ));
        }
        let tasks = tasks.into_iter().take(MAX_TASKS);
        let mut tasks: Vec<Task> = tasks
            .filter_map(|task| Task::read(host.platform, &tree.display(&file), &document, task))
            .collect();
        tasks.sort_by_key(|task| !task.is_default);
        Some(Self {
            root: &folder.root,
            variables,
            tasks,
        })
    }
}

/// The properties of a task: its own for the system, its own, and those the
/// file gives all tasks.
struct Layers<'v>([&'v Value; 4]);

impl<'v> Layers<'v> {
    fn get(&self, key: &str) -> &'v Value {
        let mut values = self.0.iter().map(|layer| &layer[key]);
        values
            .find(|value| !value.is_null())
            .unwrap_or(&Value::Null)
    }

    fn option(&self, key: &str) -> &'v Value {
        let mut values = self.0.iter().map(|layer| &layer["options"][key]);
        values
            .find(|value| !value.is_null())
            .unwrap_or(&Value::Null)
    }

    fn env(&self) -> BTreeMap<String, String> {
        let env = self.0.iter().rev().map(|layer| &layer["options"]["env"]);
        let variables = env.filter_map(Value::as_object).flatten();
        variables
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
            .collect()
    }
}

impl Task {
    /// The `task` of a `document` in the file `file`, when it runs a command.
    fn read(platform: Platform, file: &str, document: &Value, task: &Value) -> Option<Self> {
        let system = platform.task_key();
        let layers = Layers([&task[system], task, &document[system], document]);
        let command = Text::read(layers.get("command"))?;
        let args = layers.get("args").as_array().into_iter().flatten();
        let args: Vec<Text> = args.filter_map(Text::read).collect();
        let label = task["label"].as_str().or_else(|| task["taskName"].as_str());
        let mut read = Self {
            origin: format!("{file} (task {})", label.unwrap_or("without a name")),
            is_default: match &task["group"]["isDefault"] {
                Value::Bool(is_default) => *is_default,
                pattern => pattern.is_string(),
            },
            takes_open_file: command.names_open_file() || args.iter().any(Text::names_open_file),
            is_foreign: false,
            shell: None,
            command,
            args,
            directory: layers.option("cwd").as_str().unwrap_or_default().to_owned(),
            env: layers.env(),
        };
        let is_shell_command = layers.get("isShellCommand").as_bool() == Some(true);
        read.shell = match layers.get("type").as_str() {
            Some("cppbuild") => Some(Shell::Cmd),
            Some("shell") => Some(windows_shell(&layers)),
            _ if is_shell_command => Some(Shell::Cmd),
            _ => None,
        };
        if platform == Platform::Windows {
            read.is_foreign = read.command.value.starts_with('/');
        } else {
            read.is_foreign = read.is_for_windows();
            if read.shell.is_some() && !read.is_foreign {
                read.shell = Some(Shell::Posix);
            }
        }
        Some(read)
    }

    /// Whether the command starts a compiler of Windows, and so is written
    /// for its shells, wherever it is read.
    fn is_for_windows(&self) -> bool {
        let shell = self.shell.unwrap_or(Shell::Cmd);
        let texts = self.args.iter().chain([&self.command]);
        let tokens = texts.flat_map(|text| shell.split(&text.value, &|_| None));
        tokens.into_iter().any(|token| match token {
            Token::Word(word) => driver_from_name(&word).is_some_and(|driver| {
                driver.family == CompilerFamily::Msvc || word.to_lowercase().ends_with(".exe")
            }),
            _ => false,
        })
    }

    /// The words of the command line.
    fn tokens(&self, host: &Host, variables: &Variables) -> Vec<Token> {
        let left = Cell::new(MAX_ENVIRONMENT);
        let env = |name: &str| {
            let value = match self.env.get(name) {
                Some(value) => variables.resolve(value).text,
                None => (host.env)(name)?,
            };
            left.set(left.get().checked_sub(value.len())?);
            Some(value)
        };
        let texts = [&self.command].into_iter().chain(&self.args);
        let values = texts.map(|text| (text.quoting, variables.resolve(&text.value)));
        let Some(shell) = self.shell else {
            let words = values.map(|(_, value)| match value.missing {
                Some(reference) => Token::Unknown(reference),
                None => Token::Word(value.text),
            });
            return words.collect();
        };
        let words = values.map(|(quoting, value)| match quoting {
            Some(Quoting::Weak) => format!("\"{}\"", value.text),
            Some(Quoting::Literal) => shell.quote(&value.text),
            // A command without arguments is the whole command line.
            None if self.args.is_empty() => value.text,
            None if shell.is_quoted_whole(&value.text) => shell.quote(&value.text),
            None => value.text,
        });
        let line = words.collect::<Vec<_>>().join(" ");
        shell.split(&line, &env)
    }

    /// The runs of a compiler among the commands of `tokens`.
    fn compiles(&self, tree: &Tree, file: &TaskFile, tokens: &[Token]) -> Vec<Compile> {
        let cwd = file.variables.resolve(&self.directory);
        // The editor's own default stands in for a directory it cannot name.
        let known = match cwd.missing {
            None => cwd.text.as_str(),
            Some(_) => "",
        };
        let mut directory = resolve_path(file.root, known);
        let mut compiles = Vec::new();
        for command in tokens.split(|token| *token == Token::End) {
            let start = command.iter().position(|token| !is_prefix(token));
            let Some((Token::Word(program), words)) =
                start.and_then(|start| command[start..].split_first())
            else {
                continue;
            };
            if driver_from_name(program).is_some() {
                let mut compile = self.compile(tree, &directory, program, words);
                compile.left_out.extend(cwd.missing.clone());
                compiles.push(compile);
            } else if matches!(program.as_str(), "cd" | "chdir" | "pushd" | "Set-Location") {
                match words.last() {
                    Some(Token::Word(to)) => directory = resolve_path(&directory, to),
                    // Where the other commands run is not known.
                    Some(_) => break,
                    None => {}
                }
            }
        }
        compiles
    }

    fn compile(&self, tree: &Tree, directory: &Path, compiler: &str, words: &[Token]) -> Compile {
        let driver = driver_from_name(compiler);
        let speaks_cl = driver.is_some_and(|driver| driver.family == CompilerFamily::Msvc);
        let known = words.iter().filter_map(Token::word).collect();
        let arguments = Arguments::read(tree, known, directory, speaks_cl);
        let mut left_out: Vec<String> = words.iter().filter_map(Token::unknown).collect();
        left_out.extend(arguments.left_out);
        Compile {
            directory: directory.to_path_buf(),
            libraries: arguments.libraries,
            is_complete: !self.takes_open_file && left_out.is_empty(),
            is_foreign: self.is_foreign,
            origin: self.origin.clone(),
            options: arguments.options,
            files: arguments.files,
            is_cpp: driver.is_some_and(|driver| driver.cxx),
            left_out,
        }
    }
}

/// The shell a task of type `shell` runs in on Windows: the one its options
/// name, else PowerShell.
fn windows_shell(layers: &Layers) -> Shell {
    let program = layers.option("shell")["executable"].as_str();
    match compile_command_leaf(program.unwrap_or_default()).as_str() {
        "cmd" => Shell::Cmd,
        "bash" | "sh" | "zsh" => Shell::Posix,
        _ => Shell::Pwsh,
    }
}

/// Whether `token` may stand before the name of a program: `CC=gcc`, `ccache`.
fn is_prefix(token: &Token) -> bool {
    let Token::Word(word) = token else {
        return false;
    };
    let is_name = |name: &str| {
        name.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    };
    matches!(word.as_str(), "env" | "time" | "call" | "exec")
        || word.split_once('=').is_some_and(|(name, _)| is_name(name))
        || is_compiler_launcher_leaf(&compile_command_leaf(word))
}

impl Text {
    fn read(value: &Value) -> Option<Self> {
        if let Value::String(value) = value {
            return Some(Self {
                value: value.clone(),
                quoting: None,
            });
        }
        let quoting = match value["quoting"].as_str() {
            Some("weak") => Quoting::Weak,
            _ => Quoting::Literal,
        };
        let value = texts(&value["value"]).join(" ");
        (!value.is_empty()).then_some(Self {
            value,
            quoting: Some(quoting),
        })
    }

    fn names_open_file(&self) -> bool {
        self.value.contains("${file") || self.value.contains("${relativeFile")
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{arguments, import_on, write};
    use super::super::Platform;
    use crate::auto::msbuild_import::normalize_lexically;
    use harness_gen::build_safety::make_path;

    fn write_sources(root: &std::path::Path, files: &[&str]) {
        for file in files {
            write(root, file, "");
        }
    }

    #[test]
    fn a_task_gives_the_sources_it_names_their_flags() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/tasks.json",
            r#"{
                "version": "2.0.0",
                "tasks": [
                    {"label": "clean", "type": "shell", "command": "rm -rf ${command:x.y}"},
                    {
                        "label": "test", "type": "shell",
                        "command": "mkdir -p out && cd tests && V=1 ccache g++ -std=c++17 -DTEST *.cpp ../src/*.c -I. $(pkg-config --cflags gtest) -o ../out/t && ../out/t a.c"
                    },
                    {
                        "label": "build", "type": "shell", "command": "gcc",
                        "args": [
                            "-std=c11", "-DMODE=2", "-DNAME=\\\"x\\\"",
                            {"value": "-DTEXT=\"a b\"", "quoting": "strong"},
                            "-I", "${workspaceFolder}/inc dir", "-Ilib",
                            "*.c", "../main.c", "no.c", "-o", "app",
                        ],
                        "options": {"cwd": "${workspaceFolder}/src"},
                        "group": {"kind": "build", "isDefault": true},
                    },
                ],
            }"#,
        );
        write_sources(
            root,
            &[
                "src/a.c",
                "src/b.c",
                "main.c",
                "tests/t.cpp",
                "other.c",
                "a.c",
            ],
        );
        let import = import_on(Platform::Linux, root);
        let build = "clang -std=c11 -DMODE=2 -DNAME=\"x\" -DTEXT=\"a b\" -IROOT/inc dir \
                     -IROOT/src/lib -c";
        for (file, expected) in [
            ("src/a.c", Some(format!("{build} ROOT/src/a.c"))),
            ("src/b.c", Some(format!("{build} ROOT/src/b.c"))),
            ("main.c", Some(format!("{build} ROOT/main.c"))),
            (
                "tests/t.cpp",
                Some("clang -std=c++17 -DTEST -IROOT/tests -c ROOT/tests/t.cpp".to_owned()),
            ),
            ("other.c", None),
            ("a.c", None),
        ] {
            assert_eq!(arguments(root, &import, file), expected, "{file}");
        }
        let root = normalize_lexically(root);
        for entry in &import.entries {
            let is_test = entry.file().starts_with(root.join("tests"));
            let directory = root.join(if is_test { "tests" } else { "src" });
            assert_eq!(make_path(entry.directory()), make_path(&directory));
        }
        assert_eq!(
            import.read(),
            [
                "read 3 entries from .vscode/tasks.json (task build)",
                "read 1 entry from .vscode/tasks.json (task test)"
            ]
        );
        assert_eq!(import.notes.len(), 2, "{:?}", import.notes);
        assert!(import.notes[0].starts_with(".vscode/tasks.json (task build): "));
        assert!(import.notes[0].ends_with(": no.c"), "{:?}", import.notes);
        assert!(import.notes[1].contains("$(pkg-config --cflags gtest)"));
    }

    /// A command that names a source is that source's build. One for whatever
    /// file is open may be the default the editor wrote.
    #[test]
    fn settings_add_what_a_task_lacks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux",
                "includePath": ["${workspaceFolder}/api", "${workspaceFolder}/vendor/**"],
                "defines": ["MODE=1", "EXTRA", "_DEBUG", "UNICODE"],
                "forcedInclude": ["${workspaceFolder}/pre.h"],
                "cStandard": "c99",
                "cppStandard": "c++23",
                "compilerArgs": ["-funsigned-char"]
            }]}"#,
        );
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [
                {"label": "open", "type": "shell", "command": "gcc -DMODE=3 -std=c11 ${file}",
                 "group": {"kind": "build", "isDefault": true}},
                {"label": "all", "type": "shell", "command": "gcc -DMODE=2 -Iinc a.c"}
            ]}"#,
        );
        write(root, "a.c", "#include \"x.h\"\n");
        write_sources(
            root,
            &["b.c", "c.cpp", "pre.h", "api/README", "vendor/x/x.h"],
        );
        let import = import_on(Platform::Linux, root);
        for (file, expected) in [
            (
                "a.c",
                "clang -DMODE=2 -IROOT/inc -std=gnu99 -idirafter ROOT/api -idirafter ROOT/vendor/x \
                 -c ROOT/a.c",
            ),
            (
                "b.c",
                "clang -DMODE=3 -std=c11 -DEXTRA -include ROOT/pre.h -funsigned-char \
                 -idirafter ROOT/api -c ROOT/b.c",
            ),
            (
                "c.cpp",
                "clang -DMODE=3 -std=c++2b -DEXTRA -include ROOT/pre.h -funsigned-char \
                 -idirafter ROOT/api -c ROOT/c.cpp",
            ),
        ] {
            assert_eq!(arguments(root, &import, file).as_deref(), Some(expected));
        }
        let settings = ".vscode/c_cpp_properties.json (configuration Linux)";
        assert_eq!(
            import.read(),
            [
                format!("read 2 entries from .vscode/tasks.json (task open) and {settings}"),
                // For `pre.h`.
                format!("read 1 entry from {settings}"),
                format!("read 1 entry from .vscode/tasks.json (task all) and {settings}"),
            ]
        );
    }

    /// The settings name paths from their folder, wherever a task compiles, and
    /// the standard of a task is that of the build.
    #[test]
    fn the_arguments_of_the_settings_hold_for_their_folder() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/c_cpp_properties.json",
            r#"{"configurations": [{
                "name": "Linux", "includePath": [], "cppStandard": "c++17",
                "compilerArgs": ["-Iapi/v1", "-include", "api/v1/pre.h"]
            }]}"#,
        );
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [{"type": "cppbuild", "label": "build active file", "command": "g++",
                "args": ["-std=c++14", "${file}"], "options": {"cwd": "${fileDirname}"}}]}"#,
        );
        write_sources(root, &["src/a.cpp", "api/v1/pre.h"]);
        let import = import_on(Platform::Linux, root);
        assert_eq!(
            arguments(root, &import, "src/a.cpp").as_deref(),
            Some("clang -std=c++14 -IROOT/api/v1 -include ROOT/api/v1/pre.h -c ROOT/src/a.cpp")
        );
    }

    /// `${file}` is whatever source is open: a tree of programs of one file
    /// each, or of one directory each.
    #[test]
    fn a_task_for_the_open_file_is_for_every_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [
                {
                    "type": "cppbuild", "label": "C", "command": "/usr/bin/gcc",
                    "args": ["-std=${input:std}", "-DN=${fileBasenameNoExtension}", "${file}",
                             "-o", "${fileDirname}/${fileBasenameNoExtension}"],
                    "options": {"cwd": "${fileDirname}"},
                    "group": {"kind": "build", "isDefault": true}
                },
                {
                    "type": "cppbuild", "label": "C++",
                    "command": {"value": "/usr/bin/g++", "quoting": "strong"},
                    "args": ["-std=c++20", "-Iinc", "${relativeFileDirname}/*.cpp", "-o", "x"]
                }
            ], "inputs": [{"id": "std", "type": "pickString", "default": "c11"}]}"#,
        );
        write(
            root,
            "own/.vscode/tasks.json",
            r#"{"version": "0.1.0", "command": "gcc", "isShellCommand": true,
                "args": ["-DOWN", "${file}"]}"#,
        );
        write_sources(
            root,
            &[
                "ex 1/a.c",
                "ex2/b.cpp",
                "ex2/sub/c.cpp",
                "own/d.c",
                "own/e.cc",
                "ex2/f.h",
            ],
        );
        let import = import_on(Platform::Linux, root);
        for (file, expected) in [
            ("ex 1/a.c", Some("clang -std=c11 -DN=a -c ROOT/ex 1/a.c")),
            (
                "ex2/b.cpp",
                Some("clang -std=c++20 -IROOT/inc -c ROOT/ex2/b.cpp"),
            ),
            (
                "ex2/sub/c.cpp",
                Some("clang -std=c++20 -IROOT/inc -c ROOT/ex2/sub/c.cpp"),
            ),
            ("own/d.c", Some("clang -DOWN -c ROOT/own/d.c")),
            // Only the C compiler takes this one.
            ("own/e.cc", Some("clang -DOWN -c ROOT/own/e.cc")),
            ("ex2/f.h", None),
        ] {
            assert_eq!(
                arguments(root, &import, file).as_deref(),
                expected,
                "{file}"
            );
        }
        assert!(import.notes.is_empty(), "{:?}", import.notes);
    }

    #[test]
    fn the_command_of_the_system_is_split_by_its_rules() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/tasks.json",
            r#"{
                "windows": {"options": {"shell": {"executable": "C:\\Windows\\cmd.exe"}}},
                "tasks": [
                    {
                        "label": "build", "type": "shell",
                        "command": "gcc", "args": ["-DPOSIX", "main.c"],
                        "windows": {
                            "command": "\"C:\\VS 17\\vcvars64.bat\"",
                            "args": [
                                "&&", "cl.exe", "/nologo", "/DNAME=\\\"it's\\\"", "/I", "inc\\sub",
                                "@build.rsp", "/std:c11", "${workspaceFolder}\\src\\*.c",
                                "/Fe:", "x.exe", "/link", "ws2_32.lib"
                            ]
                        }
                    },
                    {
                        "label": "mingw", "type": "shell",
                        "command": "C:\\MinGW\\bin\\g++.exe",
                        "args": ["-Iinc\\sub", "${workspaceFolder}\\tool\\t.cpp"]
                    },
                    {
                        "label": "msvc", "type": "process", "command": "clang-cl",
                        "args": ["/TC", "/DP=a b", "${workspaceFolder}\\lib\\l.c"]
                    }
                ]
            }"#,
        );
        write(root, "build.rsp", "/DRSP\r\n/DT=\\\"a\\\"");
        write_sources(root, &["src/a.c", "main.c", "tool/t.cpp", "lib/l.c"]);
        for (platform, file, expected) in [
            (
                Platform::Windows,
                "src/a.c",
                Some("-DNAME=\"it's\" -IROOT/inc/sub -DRSP -DT=\"a\" -std=c11"),
            ),
            (Platform::Windows, "main.c", None),
            (Platform::Linux, "src/a.c", None),
            (Platform::Linux, "main.c", Some("-DPOSIX")),
            (Platform::Windows, "tool/t.cpp", Some("-IROOT/inc/sub")),
            (Platform::Linux, "tool/t.cpp", Some("-IROOT/inc/sub")),
            (Platform::Windows, "lib/l.c", Some("-DP=a b")),
            (Platform::Linux, "lib/l.c", Some("-DP=a b")),
        ] {
            let found = arguments(root, &import_on(platform, root), file);
            let expected = expected.map(|flags| format!("clang {flags} -c ROOT/{file}"));
            assert_eq!(found, expected, "{platform:?} {file}");
        }
    }

    /// The editor hands the shell one line, so what one argument opens another
    /// may close, and what the editor does not know the shell may.
    #[test]
    fn the_arguments_are_one_line_for_the_shell() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [{
                "label": "b", "type": "shell", "command": "gcc",
                "args": [
                    "`pkg-config", "--cflags", "gtk`", "-I${SDK}/i", "-I$SDK/j",
                    {"value": "-I$SDK/k l", "quoting": "weak"}, "-I${NO}/m",
                    {"value": "-DS=it's", "quoting": "strong"}, "-DT=\\\"${workspaceFolderBasename}\\\"",
                    "a.c", "2>&1", "|", "tee", "b.c"
                ],
                "options": {"env": {"SDK": "${workspaceFolder}/sdk"}}
            }]}"#,
        );
        write_sources(root, &["a.c", "b.c"]);
        let import = import_on(Platform::Linux, root);
        let name = root.file_name().unwrap().to_string_lossy();
        assert_eq!(
            arguments(root, &import, "a.c"),
            Some(format!(
                "clang -IROOT/sdk/i -IROOT/sdk/j -IROOT/sdk/k l -DS=it's -DT=\"{name}\" \
                 -c ROOT/a.c"
            ))
        );
        assert_eq!(import.entries.len(), 1);
        let [note] = &import.notes[..] else {
            panic!("{:?}", import.notes);
        };
        assert!(
            note.contains("left out ${NO}, `pkg-config --cflags gtk` ("),
            "{note}"
        );
    }

    #[test]
    fn a_task_reaches_no_source_out_of_the_tree() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        write(temp.path(), "out/outside.c", "");
        write(
            &root,
            ".vscode/tasks.json",
            r#"{"tasks": [{"label": "b", "type": "shell",
                "command": "gcc -DX ../out/outside.c ../out/*.c ../**/*.c link.c in.c"}]}"#,
        );
        write_sources(&root, &["in.c"]);
        #[cfg(unix)]
        std::os::unix::fs::symlink("../out/outside.c", root.join("link.c")).unwrap();
        let import = import_on(Platform::Linux, &root);
        assert_eq!(import.entries.len(), 1);
        assert!(arguments(&root, &import, "in.c").is_some());
    }

    /// A command for the open file is worked out for every source.
    #[test]
    fn the_work_on_tasks_is_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let define = format!("-DX={}", "1".repeat(100_000));
        let tasks = serde_json::json!({"tasks": [{
            "label": "b", "type": "shell",
            "command": "echo", "args": [define, "$A$A$A", "&&", "gcc", "${file}"],
            "options": {"env": {"A": "1".repeat(100_000)}},
        }]});
        write(root, ".vscode/tasks.json", &tasks.to_string());
        let names: Vec<String> = (0..100).map(|index| format!("{index}.c")).collect();
        write_sources(root, &names.iter().map(String::as_str).collect::<Vec<_>>());
        let import = import_on(Platform::Linux, root);
        assert!((1..100).contains(&import.entries.len()));
        let left_out = 100 - import.entries.len();
        assert_eq!(import.notes.len(), 1, "{:?}", import.notes);
        assert!(import.notes[0].contains(&format!("applied to {left_out} sources")));
    }

    /// Where a command runs decides which sources its names stand for.
    #[test]
    fn a_directory_that_is_not_known_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(
            root,
            ".vscode/tasks.json",
            r#"{"tasks": [{
                "label": "b", "type": "shell", "command": "gcc -DX a.c ${workspaceFolder}/b.c",
                "options": {"cwd": "${command:ext.dir}/sub"}
            }]}"#,
        );
        write_sources(root, &["a.c", "b.c"]);
        let import = import_on(Platform::Linux, root);
        let command = "clang -DX -c ROOT/b.c".to_owned();
        assert_eq!(arguments(root, &import, "b.c"), Some(command));
        assert_eq!(import.notes.len(), 1, "{:?}", import.notes);
        assert!(import.notes[0].contains("${command:ext.dir}"));
    }
}
