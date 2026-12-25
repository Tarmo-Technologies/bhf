// SPDX-License-Identifier: Apache-2.0

//! The macros a C or C++ source is compiled with in a harness, by which the
//! preprocessing of discovery tells what is compiled: those its compile flags
//! define, and those the compiler defines by itself (`__cplusplus`, `_WIN32`,
//! `__x86_64__`), which no compile command names.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use harness_gen::build_safety::harness_cxx_standard;

use crate::auto::candidate::Lang;
use crate::generate_harness::{are_flags_supposed, compile_database_flags_for_source};
use crate::toolchain::{effective_compilers, predefined_macros, ENV_TARGET_FLAGS};

/// How many sets of options the compiler is asked with. The sources of a
/// project share a few; in a hostile one each could have its own.
const MAX_ASKED: usize = 64;

/// The text each macro stands for, by its name.
type Macros = HashMap<String, String>;

/// The macros a compiler defines by itself, each with its text.
type Predefined = Arc<[(String, String)]>;

/// The macros of one source.
#[derive(Debug, Default)]
pub(super) struct SourceMacros {
    is_cpp: bool,
    /// Those of its flags on which depends what the compiler defines by itself.
    options: Vec<String>,
    /// What its flags define, and `None` for what they undefine.
    given: BTreeMap<String, Option<String>>,
    /// Whether its build may define more.
    are_supposed: bool,
}

impl SourceMacros {
    pub(super) fn of(source: &Path, lang: Lang) -> Self {
        let flags = compile_database_flags_for_source(source);
        Self {
            are_supposed: are_flags_supposed(source),
            ..Self::from_flags(lang == Lang::Cpp, &flags)
        }
    }

    pub(super) fn from_flags(is_cpp: bool, flags: &[String]) -> Self {
        let mut macros = Self {
            is_cpp,
            ..Self::default()
        };
        let mut flags = flags.iter().map(String::as_str);
        while let Some(flag) = flags.next() {
            if chooses_macros(flag) {
                macros.options.push(flag.to_owned());
            }
            let definition = match flag.split_at_checked(2) {
                Some(("-D" | "-U", "")) => flags.next().unwrap_or_default(),
                Some(("-D" | "-U", definition)) => definition,
                _ => continue,
            };
            let (name, value) = definition.split_once('=').unwrap_or((definition, "1"));
            if !name.is_empty() {
                let value = flag.starts_with("-D").then(|| value.to_owned());
                macros.given.insert(name.to_owned(), value);
            }
        }
        macros
    }

    /// Whether the macros are known well enough to leave out what they compile
    /// out: the flags are those of a compile command that defines some.
    pub(super) fn has_project_context(&self) -> bool {
        !self.are_supposed && self.given.values().any(Option::is_some)
    }

    /// All of them, by name.
    pub(super) fn all(&self) -> Vec<(String, String)> {
        let predefined = predefined(self.is_cpp, &self.options);
        let others = predefined.iter();
        let others = others.filter(|(name, _)| !self.given.contains_key(name));
        let given = self.given.iter();
        let given = given.filter_map(|(name, value)| Some((name.clone(), value.clone()?)));
        others.cloned().chain(given).collect()
    }
}

/// Whether the macros a compiler defines by itself can depend on `flag`: on a
/// target, a language standard, or a feature of the processor or the language.
fn chooses_macros(flag: &str) -> bool {
    let mut starts = ["-std=", "-f", "-m", "--target="].iter();
    matches!(flag, "-ansi" | "-pthread") || starts.any(|start| flag.starts_with(start))
}

/// What decides on the macros a compiler defines by itself, for a key of what
/// was found with them.
pub(super) fn compiler_identity() -> String {
    let compilers = effective_compilers();
    let of_run = |variable: &str| std::env::var(variable).unwrap_or_default();
    let of_run = [ENV_TARGET_FLAGS, "VSCMD_ARG_TGT_ARCH", "BHF_CXX_STD"].map(of_run);
    format!("{}|{}|{}", compilers.cc, compilers.cxx, of_run.join("|"))
}

/// Whether the compiler of a harness defines the macro `name` by itself, in C
/// or in C++.
pub(super) fn is_defined_by_compiler(name: &str) -> bool {
    let answers = [false, true].map(|is_cpp| predefined(is_cpp, &[]));
    let mut names = answers.iter().flat_map(|macros| macros.iter());
    names.any(|(own, _)| own == name)
}

/// The macros the compiler of a harness defines by itself with the `options` of
/// a source.
fn predefined(is_cpp: bool, options: &[String]) -> Predefined {
    static ANSWERS: LazyLock<Mutex<Answers>> = LazyLock::new(Mutex::default);
    let mut answers = ANSWERS.lock().unwrap_or_else(PoisonError::into_inner);
    answers.get(is_cpp, options, ask)
}

/// What compilers define by themselves, by the compiler, whether for C++, and
/// the options.
#[derive(Default)]
struct Answers(HashMap<(String, bool, Vec<String>), Predefined>);

impl Answers {
    /// The macros with the `options` of a source, for which `ask` is called
    /// once.
    fn get(
        &mut self,
        is_cpp: bool,
        options: &[String],
        ask: impl FnOnce(bool, &[String]) -> Macros,
    ) -> Predefined {
        let compiler = compiler_identity();
        let key = |options: &[String]| (compiler.clone(), is_cpp, options.to_vec());
        let is_too_many = self.0.len() >= MAX_ASKED && !self.0.contains_key(&key(options));
        let options = if is_too_many { &[] } else { options };
        let answer = self.0.entry(key(options));
        let answer = answer.or_insert_with(|| ask(is_cpp, options).into_iter().collect());
        answer.clone()
    }
}

/// Ask the compiler of a harness for the macros it defines by itself with the
/// `options` of a source.
fn ask(is_cpp: bool, options: &[String]) -> Macros {
    let compilers = effective_compilers();
    let compiler = if is_cpp { compilers.cxx } else { compilers.cc };
    let options = if is_cpp {
        in_harness_standard(options)
    } else {
        options.to_vec()
    };
    let target = std::env::var(ENV_TARGET_FLAGS).unwrap_or_default();
    let target = target.split_whitespace();
    let target: Vec<&str> = target
        .filter(|flag| flag.starts_with("--target="))
        .collect();
    let answer = |options: &[String]| {
        let options = options.iter().map(String::as_str);
        predefined_macros(&compiler, is_cpp, options.chain(target.iter().copied()))
    };
    // An old compiler may not know the standard.
    let answer = answer(&options).or_else(|| answer(&[]));
    answer.map_or_else(|| assumed(is_cpp), |text| object_like_macros(&text))
}

/// The `options` of a source, in the one standard its harness is built in.
fn in_harness_standard(options: &[String]) -> Vec<String> {
    let (standards, mut others): (Vec<_>, Vec<_>) = options
        .iter()
        .cloned()
        .partition(|option| option.starts_with("-std="));
    let mut standards = standards.iter().map(|option| &option["-std=".len()..]);
    let recovered = standards.rfind(|standard| standard.contains("++"));
    others.insert(0, format!("-std={}", harness_cxx_standard(recovered)));
    others
}

/// The macros of this system and of C++, for when no compiler answers.
fn assumed(is_cpp: bool) -> Macros {
    let names: &[&str] = if cfg!(windows) {
        &["_WIN32"]
    } else if cfg!(target_os = "macos") {
        &["__APPLE__", "__MACH__"]
    } else {
        &["__linux__", "__unix__"]
    };
    let system = names.iter().map(|name| (*name, "1"));
    let language = is_cpp.then_some(("__cplusplus", "202002L"));
    let macros = system.chain(language);
    macros
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// The macros without parameters that the `#define` lines of `text` define.
fn object_like_macros(text: &str) -> Macros {
    let definitions = text
        .lines()
        .filter_map(|line| line.strip_prefix("#define "));
    definitions
        .map(|definition| definition.split_once(' ').unwrap_or((definition, "")))
        .filter(|(name, _)| !name.contains('('))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn macros(is_cpp: bool, flags: &[&str]) -> SourceMacros {
        let flags: Vec<String> = flags.iter().map(|flag| (*flag).to_owned()).collect();
        SourceMacros::from_flags(is_cpp, &flags)
    }

    #[test]
    fn the_flags_go_before_what_the_compiler_defines() {
        let flags = [
            "-DA", "-D", "B=2", "-I", "D", "-DC=x=y", "-UA", "-U", "GONE", "-D=1", "-D",
        ];
        let macros = macros(false, &flags);
        assert!(macros.has_project_context());
        let given = |name: &str| macros.given.get(name).map(Option::as_deref);
        assert_eq!(given("A"), Some(None));
        assert_eq!(given("B"), Some(Some("2")));
        assert_eq!(given("C"), Some(Some("x=y")));
        assert_eq!(given("GONE"), Some(None));
        assert_eq!(macros.given.len(), 4);
    }

    #[test]
    fn a_macro_the_flags_undefine_is_none_of_the_compiler() {
        let system = if cfg!(windows) {
            "_WIN32"
        } else if cfg!(target_os = "macos") {
            "__APPLE__"
        } else {
            "__linux__"
        };
        let value = |flags: &[&str]| {
            let macros = macros(false, flags);
            assert!(!macros.has_project_context() || flags[0].starts_with("-D"));
            let mut all = macros.all().into_iter().filter(|(name, _)| name == system);
            let found = all.next().map(|(_, value)| value);
            assert_eq!(all.next(), None, "each once");
            found
        };
        assert_eq!(value(&[]).as_deref(), Some("1"));
        assert_eq!(value(&[&format!("-U{system}")]), None);
        assert_eq!(value(&[&format!("-D{system}=7")]).as_deref(), Some("7"));
    }

    #[test]
    fn the_compiler_is_asked_with_the_options_that_choose_its_macros() {
        let flags = [
            "-std=c++17",
            "-I",
            "inc",
            "-mavx2",
            "-DX",
            "-Wall",
            "-fno-exceptions",
            "--target=x86_64-linux-gnu",
            "-pthread",
            "-ansi",
            "-nostdinc",
        ];
        let chosen = [0, 3, 6, 7, 8, 9].map(|index| flags[index]);
        assert_eq!(macros(true, &flags).options, chosen);
    }

    #[test]
    fn the_compiler_is_asked_once_for_each_set_of_options_up_to_a_limit() {
        let asked = std::cell::Cell::new(0);
        let mut answers = Answers::default();
        let mut answer = |number: usize| {
            let option = format!("-std=c++{number}");
            let answer = answers.get(true, std::slice::from_ref(&option), |_, options| {
                asked.set(asked.get() + 1);
                Macros::from([("OPTIONS".to_owned(), options.concat())])
            });
            answer[0].1 == option
        };
        assert!((0..MAX_ASKED).chain(0..MAX_ASKED).all(&mut answer));
        assert_eq!(asked.get(), MAX_ASKED);
        assert!(!(MAX_ASKED..3 * MAX_ASKED).any(&mut answer));
        assert_eq!(asked.get(), MAX_ASKED + 1);
        assert!(answer(0));
    }

    #[test]
    fn a_harness_has_one_standard() {
        let options = ["-std=c11", "-std=c++14", "-mavx2", "-std=c++17", "-ansi"];
        let options = in_harness_standard(&options.map(str::to_owned));
        assert_eq!(options, ["-std=c++17", "-mavx2", "-ansi"]);
        let options = in_harness_standard(&["-std=c++17;id".to_owned()]);
        assert_eq!(options, ["-std=gnu++20"]);
    }

    #[test]
    fn only_macros_without_parameters_are_taken() {
        let text = "#define __GNUC__ 4\n#define __INT64_C(c) c ## L\n#define F(a, b) a\n\
                    #define __VERSION__ \"a b\"\n#define __PREFIX__ \n#define EMPTY\nnoise\n";
        let expected = [
            ("__GNUC__", "4"),
            ("__VERSION__", "\"a b\""),
            ("__PREFIX__", ""),
            ("EMPTY", ""),
        ];
        let expected = expected.map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(object_like_macros(text), Macros::from(expected));
    }
}
