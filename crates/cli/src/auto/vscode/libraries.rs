// SPDX-License-Identifier: Apache-2.0

//! The libraries harnesses link, among those the compile commands of the
//! tasks name. Without them, a function of a library that is installed here
//! would be replaced by an empty one.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use super::{listed, Host, Platform};
use crate::auto::build_probe::{harness_link_libraries, is_plain_library_name};
use crate::generate_harness::bare_library_resolves;

/// Libraries of GCC's own instrumentation, which clash with those of the
/// harness.
const INSTRUMENTATION: [&str; 6] = ["asan", "hwasan", "lsan", "tsan", "ubsan", "gcov"];

/// How many libraries are looked for.
const MAX_ASKED: usize = 10_000;

pub(super) struct Libraries {
    /// The directories of `LIB`, on Windows.
    windows_dirs: Option<Vec<PathBuf>>,
    /// Whether harnesses link each library that was looked for.
    asked: HashMap<String, bool>,
    /// The libraries that are not linked, by the reason.
    skipped: BTreeMap<&'static str, BTreeSet<String>>,
}

impl Libraries {
    pub(super) fn new(host: &Host) -> Self {
        let is_windows = host.platform == Platform::Windows;
        Self {
            windows_dirs: is_windows.then(|| host.windows_dirs("LIB")),
            asked: HashMap::new(),
            skipped: BTreeMap::new(),
        }
    }

    /// The libraries of `named`, each written `name.lib`, that the harness of a
    /// source links.
    pub(super) fn linked(&mut self, named: &[String]) -> Vec<String> {
        let mut linked = named.to_vec();
        linked.retain(|name| self.is_linked(name));
        linked
    }

    fn is_linked(&mut self, library: &str) -> bool {
        if let Some(is_linked) = self.asked.get(library) {
            return *is_linked;
        }
        if self.asked.len() >= MAX_ASKED {
            let not_asked = self.skipped.entry("too many to look for each");
            not_asked.or_default().insert(library.to_owned());
            return false;
        }
        let is_linked = match &self.windows_dirs {
            Some(dirs) => {
                let (linked, skipped) = harness_link_libraries(&[library.to_owned()], dirs);
                for (name, reason) in skipped {
                    self.skipped.entry(reason).or_default().insert(name);
                }
                !linked.is_empty()
            }
            None => self.is_installed(library),
        };
        self.asked.insert(library.to_owned(), is_linked);
        is_linked
    }

    /// Whether `library` is one of this system that a harness can link.
    fn is_installed(&mut self, library: &str) -> bool {
        let name = library.trim_end_matches(".lib");
        if INSTRUMENTATION.contains(&name) {
            return false;
        }
        let is_installed = is_plain_library_name(library) && bare_library_resolves(name);
        if !is_installed {
            let missing = self.skipped.entry("not installed here").or_default();
            missing.insert(name.to_owned());
        }
        is_installed
    }

    /// Say what is not linked.
    pub(super) fn report(self, notes: &mut Vec<String>) {
        for (reason, names) in self.skipped {
            notes.push(format!(
                "the tasks of VS Code link {}, the harnesses do not ({reason}; \
                 AUTO_EXTRA_LDFLAGS adds a library a harness needs)",
                listed(names.iter().map(String::as_str))
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linked(platform: Platform, lib: &str, named: &[&str]) -> (Vec<String>, Vec<String>) {
        let env = |name: &str| (name == "LIB").then(|| lib.to_owned());
        let host = Host {
            platform,
            env: &env,
        };
        let mut libraries = Libraries::new(&host);
        let named: Vec<String> = named.iter().map(|name| (*name).to_owned()).collect();
        let found = libraries.linked(&named);
        let mut notes = Vec::new();
        libraries.report(&mut notes);
        (found, notes)
    }

    /// An empty name in `LIB` would stand for the directory bhf runs in.
    #[test]
    fn an_empty_name_is_no_library_directory() {
        for (lib, expected) in [
            (None, vec![]),
            (Some("C:/a; ;\"C:/b c\";"), vec!["C:/a", "C:/b c"]),
        ] {
            let host = Host {
                platform: Platform::Windows,
                env: &|_| lib.map(str::to_owned),
            };
            let expected = expected.into_iter().map(PathBuf::from).collect();
            assert_eq!(Libraries::new(&host).windows_dirs, Some(expected));
        }
    }

    /// The names of a list can differ with every source.
    #[test]
    fn a_library_is_looked_for_once_and_not_too_many_are() {
        let temp = tempfile::tempdir().unwrap();
        let env = |name: &str| (name == "LIB").then(|| temp.path().display().to_string());
        let host = Host {
            platform: Platform::Windows,
            env: &env,
        };
        let mut libraries = Libraries::new(&host);
        let mut linked = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            libraries.linked(&names)
        };
        for name in ["a.lib", "b.lib", "c.lib"] {
            std::fs::write(temp.path().join(name), "").unwrap();
        }
        assert_eq!(linked(&["a.lib"]), ["a.lib"]);
        std::fs::remove_file(temp.path().join("a.lib")).unwrap();
        assert_eq!(linked(&["b.lib", "a.lib"]), ["b.lib", "a.lib"]);
        let many: Vec<String> = (0..MAX_ASKED).map(|index| format!("{index}.lib")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(linked(&many).is_empty());
        assert_eq!(linked(&["b.lib", "c.lib"]), ["b.lib"]);
        let mut notes = Vec::new();
        libraries.report(&mut notes);
        assert_eq!(notes.len(), 2, "{notes:?}");
        let last = format!(
            " link {}.lib, {}.lib, c.lib, ",
            MAX_ASKED - 2,
            MAX_ASKED - 1
        );
        assert!(notes[1].contains(&last), "{notes:?}");
        assert!(notes[1].contains("(too many to look for each; "));
    }

    #[test]
    fn a_harness_links_the_libraries_that_are_here() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("ws2_32.lib"), "").unwrap();
        let lib = format!("C:/none;{}", temp.path().display());
        let (found, notes) = linked(Platform::Windows, &lib, &["ws2_32.lib", "my.lib"]);
        assert_eq!(found, ["ws2_32.lib"]);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains(" link my.lib, "), "{notes:?}");

        // `libc` is in the library directories of every Unix with a compiler.
        let here: &[&str] = if cfg!(unix) { &["c.lib"] } else { &[] };
        let named = [here, &["asan.lib", "no_such_lib_xyz.lib", "$(X).lib"]].concat();
        let (found, notes) = linked(Platform::Linux, "", &named);
        assert_eq!(found, here);
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].contains(" link $(X), no_such_lib_xyz, "),
            "{notes:?}"
        );
    }
}
