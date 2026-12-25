// SPDX-License-Identifier: Apache-2.0

//! The macros a C or C++ source is compiled with in a harness, by which the
//! preprocessing of discovery tells what is compiled: those its compile flags
//! define, and those the compiler defines by itself (`__cplusplus`, `_WIN32`,
//! `__x86_64__`), which no compile command names.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use crate::auto::candidate::Lang;
use crate::generate_harness::{are_flags_supposed, compile_database_flags_for_source};
use crate::toolchain::{effective_compilers, predefined_macros, ENV_TARGET_FLAGS};

/// The text each macro stands for, by its name.
type Macros = HashMap<String, String>;

/// The macros of one source.
#[derive(Debug, Default)]
pub(super) struct SourceMacros {
    is_cpp: bool,
    /// The language standard its flags give (`c++17`).
    standard: Option<String>,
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
            if let Some(standard) = flag.strip_prefix("-std=") {
                macros.standard = Some(standard.to_owned());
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
        let mut all = predefined(self.is_cpp, self.standard.as_deref()).to_vec();
        all.retain(|(name, _)| !self.given.contains_key(name));
        let given = self.given.iter();
        all.extend(given.filter_map(|(name, value)| Some((name.clone(), value.clone()?))));
        all
    }
}

/// What decides on the macros a compiler defines by itself, for a key of what
/// was found with them.
pub(super) fn compiler_identity() -> String {
    let compilers = effective_compilers();
    let of_run = |variable: &str| std::env::var(variable).unwrap_or_default();
    let (target, standard) = (of_run(ENV_TARGET_FLAGS), of_run("BHF_CXX_STD"));
    format!("{}|{}|{target}|{standard}", compilers.cc, compilers.cxx)
}

/// The macros the compiler of a harness defines by itself, asked once for each
/// language and standard.
fn predefined(is_cpp: bool, standard: Option<&str>) -> Arc<[(String, String)]> {
    type Known = HashMap<(String, bool, Option<String>), Arc<[(String, String)]>>;
    static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);
    // As a harness is built: `--cxx-std` goes first, and C++20 is the default.
    let of_run = is_cpp.then(|| std::env::var("BHF_CXX_STD").ok()).flatten();
    let standard = of_run.or_else(|| standard.map(str::to_owned));
    let standard = standard.or_else(|| is_cpp.then(|| "gnu++20".to_owned()));
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let key = (compiler_identity(), is_cpp, standard);
    let found = known.entry(key).or_insert_with_key(|(_, _, standard)| {
        let macros = ask(is_cpp, standard.as_deref());
        macros.into_iter().collect()
    });
    found.clone()
}

/// Ask the compiler of a harness for the macros it defines by itself.
fn ask(is_cpp: bool, standard: Option<&str>) -> Macros {
    let compilers = effective_compilers();
    let compiler = if is_cpp { compilers.cxx } else { compilers.cc };
    let target = std::env::var(ENV_TARGET_FLAGS).unwrap_or_default();
    let target = target.split_whitespace();
    let target: Vec<&str> = target
        .filter(|flag| flag.starts_with("--target="))
        .collect();
    let answer = |standard: Option<&str>| {
        let standard = standard.map(|standard| format!("-std={standard}"));
        let options = target.iter().copied().chain(standard.as_deref());
        predefined_macros(&compiler, is_cpp, options)
    };
    // An old compiler may not know the standard.
    let answer = answer(standard).or_else(|| answer(None));
    let mut macros = match &answer {
        Some(text) => object_like_macros(text),
        None => assumed(),
    };
    if is_cpp {
        // What cl gives it in every standard; its front end does not list it.
        let of_cl = || "199711L".to_owned();
        macros.entry("__cplusplus".to_owned()).or_insert_with(of_cl);
    }
    macros
}

/// The macros of this system, for when no compiler answers.
fn assumed() -> Macros {
    let names: &[&str] = if cfg!(windows) {
        &["_WIN32"]
    } else if cfg!(target_os = "macos") {
        &["__APPLE__", "__MACH__"]
    } else {
        &["__linux__", "__unix__"]
    };
    let names = names.iter();
    names
        .map(|name| ((*name).to_owned(), "1".to_owned()))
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
