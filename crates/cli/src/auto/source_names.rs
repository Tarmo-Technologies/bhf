// SPDX-License-Identifier: Apache-2.0

//! The names in the scanned tree that the dependency reports look up: those of
//! its headers, and of the templates a configure step makes headers from.
//!
//! Every target of a sweep can ask for a name, and a tree can hold hundreds of
//! thousands of files, so the tree is read once, for the first name asked for.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// A larger tree is read up to this many entries.
const MAX_ENTRIES: usize = 200_000;

/// The names in the tree under a root. What lies in the run's work directory is
/// not the project's: bhf writes placeholders for missing headers there.
pub struct SourceNames {
    root: PathBuf,
    work_dir: PathBuf,
    names: OnceLock<Names>,
}

impl SourceNames {
    pub fn new(root: &Path, work_dir: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            work_dir: work_dir.to_path_buf(),
            names: OnceLock::new(),
        }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Whether a header of the tree has this file name.
    pub(crate) fn has_header(&self, name: &str) -> bool {
        self.names().headers.contains(name)
    }

    /// The template of a generated header: the first file of the tree called
    /// `<name>.in`, `<name>.dist`, `<name>.cmake` or `<name>.cmake.in`,
    /// relative to the root.
    pub(crate) fn template_of(&self, name: &str) -> Option<&Path> {
        let templates = &self.names().templates;
        ["in", "dist", "cmake", "cmake.in"]
            .iter()
            .filter_map(|suffix| templates.get(&format!("{name}.{suffix}")))
            .min_by_key(|(place, _)| *place)
            .map(|(_, path)| path.as_path())
    }

    fn names(&self) -> &Names {
        self.names
            .get_or_init(|| Names::read(&self.root, &self.work_dir))
    }
}

#[derive(Default)]
struct Names {
    headers: HashSet<String>,
    /// The first file of each template name, with its place in the walk.
    templates: HashMap<String, (usize, PathBuf)>,
}

impl Names {
    fn read(root: &Path, work_dir: &Path) -> Self {
        let work_dir = work_dir.canonicalize().ok();
        let is_work_dir = |dir: &Path| {
            work_dir.as_deref().is_some_and(|work_dir| {
                dir.file_name() == work_dir.file_name()
                    && dir.canonicalize().is_ok_and(|dir| dir == work_dir)
            })
        };
        let mut names = Self::default();
        let mut dirs = vec![root.to_path_buf()];
        let mut entries_read = 0;
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                entries_read += 1;
                if entries_read > MAX_ENTRIES {
                    return names;
                }
                let path = entry.path();
                if !is_directory(&entry) {
                    names.add(root, &path, entries_read);
                } else if !is_work_dir(&path) {
                    dirs.push(path);
                }
            }
        }
        names
    }

    fn add(&mut self, root: &Path, path: &Path, place: usize) {
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            return;
        };
        match path.extension().and_then(OsStr::to_str) {
            Some("h" | "hpp" | "hxx") => {
                self.headers.insert(name.to_owned());
            }
            Some("in" | "dist" | "cmake") => {
                self.templates.entry(name.to_owned()).or_insert_with(|| {
                    let path = path.strip_prefix(root).unwrap_or(path);
                    (place, path.to_path_buf())
                });
            }
            _ => {}
        }
    }
}

/// Whether an entry is a directory or a link to one. The listing says which it
/// is without a look at the file, except for a link.
fn is_directory(entry: &std::fs::DirEntry) -> bool {
    match entry.file_type() {
        Ok(kind) if !kind.is_symlink() => kind.is_dir(),
        _ => entry.path().is_dir(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    fn tree(name: &str, files: &[&str]) -> TestDir {
        let dir = TestDir::new(name);
        for file in files {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        dir
    }

    /// The tree is read for the first name, and what is added to it after that
    /// is not seen.
    #[test]
    fn the_tree_is_read_once_for_the_first_name() {
        let dir = tree("names-once", &["src/a.h"]);
        let names = SourceNames::new(&dir, &dir.join("work"));
        std::fs::write(dir.join("src/early.h"), "").unwrap();
        assert!(names.has_header("a.h"));
        assert!(names.has_header("early.h"));
        std::fs::write(dir.join("src/late.h"), "").unwrap();
        std::fs::write(dir.join("src/late.h.in"), "").unwrap();
        assert!(!names.has_header("late.h"));
        assert_eq!(names.template_of("late.h"), None);
    }

    #[test]
    fn headers_and_templates_are_found_by_file_name() {
        let dir = tree(
            "names-kinds",
            &["a.h", "in/b.hpp", "in/c.hxx", "d.c", "in/deep/e.h.cmake.in"],
        );
        let names = SourceNames::new(&dir, &dir.join("work"));
        let found =
            ["a.h", "b.hpp", "c.hxx", "d.c", "e.h", "in"].map(|name| names.has_header(name));
        assert_eq!(found, [true, true, true, false, false, false]);
        assert_eq!(
            names.template_of("e.h"),
            Some(Path::new("in").join("deep").join("e.h.cmake.in").as_path())
        );
        assert_eq!(names.template_of("a.h"), None);
    }

    /// The files of a directory come before those below it, whichever of the
    /// names a template has.
    #[test]
    fn the_first_template_of_the_walk_is_named() {
        let dir = tree("names-first", &["config.h.dist", "build/config.h.in"]);
        let names = SourceNames::new(&dir, &dir.join("work"));
        assert_eq!(
            names.template_of("config.h"),
            Some(Path::new("config.h.dist"))
        );
    }

    /// A placeholder bhf wrote for a missing header does not make the project
    /// have it, wherever the work directory lies, and a directory of the
    /// project that has its name is read.
    #[test]
    fn a_header_in_the_work_directory_is_not_the_projects() {
        let dir = tree(
            "names-work-dir",
            &["work/harnesses/H-1/bankC.h", "lib/work/realC.h"],
        );
        let names = SourceNames::new(&dir, &dir.join("lib/../work"));
        assert!(!names.has_header("bankC.h"));
        assert!(names.has_header("realC.h"));
    }
}
