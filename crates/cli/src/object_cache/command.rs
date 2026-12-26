// SPDX-License-Identifier: Apache-2.0

//! A GCC-style compiler command line, taken apart into the compile of each
//! source and the link of their objects.
//!
//! Every word is one this module knows. A command with any other word (one
//! that preprocesses, writes a second file or reads one that the compiler does
//! not list) is no [`CompileCommand`], and the compiler runs it as it stands.

use std::ffi::OsString;
use std::path::Path;

/// What a command makes of its sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    /// `-c`: the object of its one source.
    Object,
    /// `-fsyntax-only`: nothing but what the compiler has to say.
    Check,
    /// Neither: a linked file.
    Link,
}

/// A source, and the `-x` language in force where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Unit {
    pub language: Option<String>,
    pub source: String,
}

/// A word of the link: one of the command line, or the object of a unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LinkWord {
    Word(String),
    Object(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CompileCommand {
    pub action: Action,
    /// The words each unit is compiled with.
    pub flags: Vec<String>,
    pub units: Vec<Unit>,
    /// The words of the link, `-o` and the output among them.
    pub link: Vec<LinkWord>,
    pub output: Option<String>,
}

/// Which part of the work a word belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// A compile reads it, and the link is given it too.
    Both,
    Link,
}

/// The options that name a directory to search for headers.
const INCLUDE_DIR_OPTIONS: &[&str] = &["-iquote", "-isystem", "-idirafter", "-I"];

/// Words of both parts whose operand is the next word.
const WITH_OPERAND: &[&str] = &[
    "-I",
    "-iquote",
    "-isystem",
    "-idirafter",
    "-D",
    "-U",
    "-include",
    "-imacros",
    "-isysroot",
    "--sysroot",
    "-target",
    "--param",
];

const LINK_WITH_OPERAND: &[&str] = &["-L", "-l", "-Xlinker", "-T", "-u", "-z", "-e"];

const LINK_WORDS: &[&str] = &[
    "-rdynamic",
    "-static-libasan",
    "-static-libubsan",
    "-static-libtsan",
    "-static-liblsan",
    "-static-libsan",
    "-shared-libsan",
    "-shared-libasan",
    "-static-libgcc",
    "-shared-libgcc",
    "-static-libstdc++",
    "-nostdlib",
    "-nostdlib++",
    "-nodefaultlibs",
    "-nostartfiles",
    "-nolibc",
    "-s",
];

const LINK_PREFIXES: &[&str] = &[
    "-L",
    "-l",
    "-Wl,",
    "-fuse-ld=",
    "--ld-path=",
    "-rtlib=",
    "--rtlib=",
    "-unwindlib=",
    "--unwindlib=",
];

const WORDS: &[&str] = &[
    "-ansi",
    "-pedantic",
    "-pedantic-errors",
    "-w",
    "-pipe",
    "-pthread",
    "-static",
    "-static-pie",
    "-pie",
    "-no-pie",
    "-shared",
    "-nostdinc",
    "-nostdinc++",
    "-undef",
    "-Qunused-arguments",
    "-O",
    "-Os",
    "-Oz",
    "-Og",
    "-Ofast",
];

const PREFIXES: &[&str] = &[
    "-D",
    "-U",
    "-I",
    "-iquote",
    "-isystem",
    "-idirafter",
    "-f",
    "-g",
    "-m",
    "-W",
    "-O0",
    "-O1",
    "-O2",
    "-O3",
    "-std=",
    "--std=",
    "-stdlib=",
    "--target=",
    "--sysroot=",
    "--gcc-toolchain=",
    "--gcc-install-dir=",
];

/// Options of the [`PREFIXES`] whose compile reads or writes a file that is
/// neither the source, a header nor the object.
const OTHER_FILES: &[&str] = &[
    "-Wa,",
    "-fauto-profile",
    "-fcallgraph-info",
    "-fcrash-diagnostics",
    "-fcxx-modules",
    "-fdeps-",
    "-fdiagnostics-add-output",
    "-fdump-",
    "-fimplicit-module",
    "-fmodule",
    "-fopt-info",
    "-foptimization-record",
    "-fpass-plugin",
    "-fpch",
    "-fplugin",
    "-fprebuilt-module",
    "-fprofile-arcs",
    "-fprofile-dir",
    "-fprofile-generate",
    "-fprofile-instr-use",
    "-fprofile-sample-use",
    "-fprofile-use",
    "-fsave-optimization-record",
    "-fstack-usage",
    "-ftest-coverage",
    "-fthinlto-index",
    "-ftime-trace",
    "-gcc",
    "-gsplit-dwarf",
];

fn starts_with_any(word: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| word.starts_with(prefix))
}

/// The part of an option of one word; `None` for one that is not known to be
/// safe to take apart.
fn part_of(word: &str) -> Option<Part> {
    if LINK_WORDS.contains(&word) || starts_with_any(word, LINK_PREFIXES) {
        return Some(Part::Link);
    }
    if WORDS.contains(&word) {
        return Some(Part::Both);
    }
    if !starts_with_any(word, PREFIXES)
        || starts_with_any(word, OTHER_FILES)
        || (word.starts_with("-Wp,") && word.contains(",-M"))
    {
        return None;
    }
    let names_a_file = word
        .split_once('=')
        .is_some_and(|(name, value)| !name.starts_with("-D") && Path::new(value).is_file());
    (!names_a_file).then_some(Part::Both)
}

fn extension(word: &str) -> &str {
    Path::new(word)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
}

fn is_source(word: &str) -> bool {
    matches!(
        extension(word),
        "c" | "cc" | "cp" | "cpp" | "cxx" | "c++" | "C" | "CPP"
    )
}

fn is_linkable(word: &str) -> bool {
    matches!(extension(word), "o" | "a" | "so" | "lo" | "obj") || word.contains(".so.")
}

impl CompileCommand {
    /// `args`, without the compiler, taken apart.
    pub(super) fn parse(args: &[OsString]) -> Option<Self> {
        let words: Vec<&str> = args.iter().map(|arg| arg.to_str()).collect::<Option<_>>()?;
        let mut command = Self {
            action: Action::Link,
            flags: Vec::new(),
            units: Vec::new(),
            link: Vec::new(),
            output: None,
        };
        let mut language = None;
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            match word {
                "-c" => command.action = Action::Object,
                "-fsyntax-only" => command.action = Action::Check,
                "-o" => {
                    let output = words.next()?;
                    command.link_words(&[word, output]);
                    command.output = Some(output.to_owned());
                }
                "-x" => language = named_language(words.next()?)?,
                _ if WITH_OPERAND.contains(&word) => {
                    let operand = words.next()?;
                    command.compile_words(&[word, operand]);
                    command.link_words(&[word, operand]);
                }
                _ if LINK_WITH_OPERAND.contains(&word) => {
                    command.link_words(&[word, words.next()?]);
                }
                _ if word.starts_with('-') => {
                    if part_of(word)? == Part::Both {
                        command.compile_words(&[word]);
                    }
                    command.link_words(&[word]);
                }
                _ if language.is_some() || is_source(word) => {
                    command.link.push(LinkWord::Object(command.units.len()));
                    command.units.push(Unit {
                        language: language.clone(),
                        source: word.to_owned(),
                    });
                }
                _ if is_linkable(word) => command.link_words(&[word]),
                _ => return None,
            }
        }
        command.is_understood().then_some(command)
    }

    fn compile_words(&mut self, words: &[&str]) {
        self.flags.extend(words.iter().map(|&word| word.to_owned()));
    }

    fn link_words(&mut self, words: &[&str]) {
        let words = words.iter().map(|&word| LinkWord::Word(word.to_owned()));
        self.link.extend(words);
    }

    fn is_understood(&self) -> bool {
        let writes_a_file = self
            .output
            .as_deref()
            .is_some_and(|output| !output.starts_with("/dev/"));
        match self.action {
            Action::Object => self.units.len() == 1 && writes_a_file,
            Action::Check => !self.units.is_empty(),
            Action::Link => !self.units.is_empty() && writes_a_file,
        }
    }
}

/// The language of `-x <name>`: `Some(None)` for `none`, which ends the last
/// one, and `None` for one that is not C or C++.
fn named_language(name: &str) -> Option<Option<String>> {
    match name {
        "none" => Some(None),
        "c" | "c++" => Some(Some(name.to_owned())),
        _ => None,
    }
}

/// The directories `flags` search for headers, each with its option, and the
/// other words. A directory given again with the same option is not searched a
/// second time, so it is listed once.
pub(super) fn split_include_dirs(flags: &[String]) -> (Vec<(&'static str, &str)>, Vec<&str>) {
    let mut dirs = Vec::new();
    let mut rest = Vec::new();
    let mut words = flags.iter().map(String::as_str);
    while let Some(word) = words.next() {
        let Some(option) = INCLUDE_DIR_OPTIONS
            .iter()
            .find(|option| word.starts_with(**option))
        else {
            rest.push(word);
            if WITH_OPERAND.contains(&word) {
                rest.extend(words.next());
            }
            continue;
        };
        let joined = &word[option.len()..];
        let dir = if joined.is_empty() {
            words.next().unwrap_or_default()
        } else {
            joined
        };
        if !dirs.contains(&(*option, dir)) {
            dirs.push((*option, dir));
        }
    }
    (dirs, rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Option<CompileCommand> {
        let args: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        CompileCommand::parse(&args)
    }

    fn link_line(command: &CompileCommand) -> String {
        let words: Vec<String> = command
            .link
            .iter()
            .map(|word| match word {
                LinkWord::Word(word) => word.clone(),
                LinkWord::Object(unit) => format!("<{unit}>"),
            })
            .collect();
        words.join(" ")
    }

    #[test]
    fn a_compile_and_link_line_is_taken_apart() {
        let command = parse(
            "-O1 -g -fsanitize=address,undefined -D_GNU_SOURCE -DNAME=1 -I . -iquote /p/src \
             -Wp,-D_FORTIFY_SOURCE=0 -o main main.c /p/a.c bhf_driver.o -Wl,--gc-sections \
             -L /lib/x -lm -pthread",
        )
        .unwrap();
        assert_eq!(command.action, Action::Link);
        assert_eq!(
            command.flags.join(" "),
            "-O1 -g -fsanitize=address,undefined -D_GNU_SOURCE -DNAME=1 -I . -iquote /p/src \
             -Wp,-D_FORTIFY_SOURCE=0 -pthread"
        );
        assert_eq!(
            command
                .units
                .iter()
                .map(|unit| unit.source.as_str())
                .collect::<Vec<_>>(),
            ["main.c", "/p/a.c"]
        );
        assert_eq!(command.output.as_deref(), Some("main"));
        assert_eq!(
            link_line(&command),
            "-O1 -g -fsanitize=address,undefined -D_GNU_SOURCE -DNAME=1 -I . -iquote /p/src \
             -Wp,-D_FORTIFY_SOURCE=0 -o main <0> <1> bhf_driver.o -Wl,--gc-sections \
             -L /lib/x -lm -pthread"
        );
    }

    #[test]
    fn a_language_holds_for_the_sources_after_it_and_not_for_the_objects() {
        let driver = parse("-x c -O2 -c -o bhf_driver.o /rt/bhf_driver.c").unwrap();
        assert_eq!(driver.action, Action::Object);
        assert_eq!(driver.flags, ["-O2"]);
        assert_eq!(driver.units[0].language.as_deref(), Some("c"));

        let mixed = parse("-o main main.cpp -x c a.c -x none b.o c.cc").unwrap();
        let languages: Vec<_> = mixed.units.iter().map(|u| u.language.as_deref()).collect();
        assert_eq!(languages, [None, Some("c"), None]);
        assert_eq!(link_line(&mixed), "-o main <0> <1> b.o <2>");
    }

    #[test]
    fn a_syntax_check_keeps_the_flags_of_the_build() {
        let check = parse("-O1 -Dmain=renamed -fsyntax-only main.c /p/a.c").unwrap();
        assert_eq!(check.action, Action::Check);
        assert_eq!(check.flags, ["-O1", "-Dmain=renamed"]);
        assert_eq!(check.units.len(), 2);
    }

    #[test]
    fn a_command_with_anything_else_is_left_alone() {
        for line in [
            "--version",
            "-dumpmachine",
            "-dM -E -x c -",
            "-E a.c",
            "-S -o a.s a.c",
            "-o main a.o b.o",
            "-c -o a.o a.c b.c",
            "-c a.c",
            "-o main",
            "main.c",
            "-o main @flags main.c",
            "-o main main.c start.S",
            "-o main main.c layout.ld",
            "-o /dev/null main.c",
            "-MD -o main main.c",
            "-MMD -c -o a.o a.c",
            "-Wp,-MD,a.d -c -o a.o a.c",
            "-Wa,-al=a.lst -c -o a.o a.c",
            "-save-temps -o main main.c",
            "--coverage -o main main.c",
            "-fprofile-arcs -o main main.c",
            "-fprofile-instr-use=x.profdata -o main main.c",
            "-fplugin=x.so -o main main.c",
            "-fmodules -o main main.c",
            "-gsplit-dwarf -o main main.c",
            "-Xclang -load -o main main.c",
            "-x assembler -o main main.c",
            "-o main -x c a.o -unheard-of",
        ] {
            assert_eq!(parse(line), None, "{line}");
        }
    }

    #[test]
    fn an_option_that_names_a_file_leaves_the_command_alone() {
        let list = tempfile::NamedTempFile::new().unwrap();
        let line = |option: &str| format!("{option}={} -o main main.c", list.path().display());
        assert_eq!(parse(&line("-fsanitize-ignorelist")), None);
        assert!(parse(&line("-DCONFIG")).is_some());
        assert!(parse("--sysroot=/ -o main main.c").is_some());
    }

    #[test]
    fn a_repeated_include_dir_counts_once() {
        let flags: Vec<String> =
            "-O1 -I . -iquote /p/src -idirafter /p/src -include x.h -iquote /p/src -I/q -isystem /s -I ."
                .split(' ')
                .map(str::to_owned)
                .collect();
        let (dirs, rest) = split_include_dirs(&flags);
        assert_eq!(
            dirs,
            [
                ("-I", "."),
                ("-iquote", "/p/src"),
                ("-idirafter", "/p/src"),
                ("-I", "/q"),
                ("-isystem", "/s"),
            ]
        );
        assert_eq!(rest, ["-O1", "-include", "x.h"]);
    }
}
