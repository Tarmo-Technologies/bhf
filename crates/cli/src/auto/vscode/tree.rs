// SPDX-License-Identifier: Apache-2.0

//! Bounded listings of the scanned tree, and the check that a path a settings
//! file names lies in it.

use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::auto::msbuild_import::{glob_matches, normalize_lexically, slash_text};

/// How many directory entries all listings of one import look at together.
const MAX_ENTRIES: usize = 2_000_000;
/// How deep a listing goes, which is also how deep the C/C++ extension follows
/// a wildcard.
const MAX_DEPTH: usize = 15;

/// The scanned tree.
pub(super) struct Tree {
    root: PathBuf,
    canonical: PathBuf,
    /// bhf's own work directory, which may lie in the tree.
    work: PathBuf,
    entries_left: Cell<usize>,
}

impl Tree {
    pub(super) fn new(root: &Path, work: &Path) -> Self {
        Self {
            root: normalize_lexically(root),
            canonical: canonical(root),
            work: canonical(work),
            entries_left: Cell::new(MAX_ENTRIES),
        }
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// Whether `path` exists in the tree once its symbolic links are followed.
    pub(super) fn holds(&self, path: &Path) -> bool {
        path.canonicalize()
            .is_ok_and(|path| path.starts_with(&self.canonical))
    }

    /// `path` as reports name it: relative to the tree when it lies there.
    pub(super) fn display(&self, path: &Path) -> String {
        match path.strip_prefix(&self.root) {
            Ok(relative) if relative.as_os_str().is_empty() => ".".to_owned(),
            Ok(relative) => slash_text(relative),
            Err(_) => slash_text(path),
        }
    }

    /// Whether the listings left something out for its number or depth.
    pub(super) fn is_exhausted(&self) -> bool {
        self.entries_left.get() == 0
    }

    /// Call `visit` with each entry below `dir` and whether it is a directory:
    /// a directory at a time, the nearest first, by name. A symbolic link
    /// counts as a file. Version control, editor and output directories are
    /// reported and not entered.
    pub(super) fn walk(&self, dir: &Path, visit: &mut dyn FnMut(&Path, bool)) {
        let mut queue = VecDeque::from([(dir.to_path_buf(), 0)]);
        while let Some((dir, depth)) = queue.pop_front() {
            for (path, is_dir) in self.entries(&dir) {
                visit(&path, is_dir);
                if is_dir && depth < MAX_DEPTH && self.is_entered(&path) {
                    queue.push_back((path, depth + 1));
                }
            }
        }
    }

    /// The files, links and directories in `dir` with whether each is a
    /// directory, by name.
    fn entries(&self, dir: &Path) -> Vec<(PathBuf, bool)> {
        let left = self.entries_left.get();
        let mut entries: Vec<(PathBuf, bool)> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(left)
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                let is_dir = kind.is_dir();
                (is_dir || kind.is_file() || kind.is_symlink()).then(|| (entry.path(), is_dir))
            })
            .collect();
        entries.sort();
        self.entries_left
            .set(left.saturating_sub(entries.len() + 1));
        entries
    }

    fn is_entered(&self, dir: &Path) -> bool {
        let name = dir.file_name().unwrap_or_default().to_string_lossy();
        !name.starts_with('.')
            && !matches!(name.as_ref(), "target" | "node_modules" | "bhf_work")
            && !(dir.file_name() == self.work.file_name() && canonical(dir) == self.work)
    }

    /// The existing paths `pattern` names: a path whose components may hold
    /// `*` and `?`, or be `**` for any number of directories. `fold_case`
    /// matches names as Windows does.
    pub(super) fn glob(&self, pattern: &Path, fold_case: bool) -> Vec<PathBuf> {
        let text = pattern.to_string_lossy();
        let mut parts: Vec<&str> = text.split('/').collect();
        parts.dedup_by(|a, b| *a == "**" && *b == "**");
        let fixed = parts
            .iter()
            .position(|part| is_wildcard(part))
            .unwrap_or(parts.len());
        let mut base = parts[..fixed].join("/");
        if fixed == 1 {
            // The root itself: `/` or `C:/`.
            base.push('/');
        }
        let mut found = BTreeSet::new();
        self.search(Path::new(&base), &parts[fixed..], fold_case, 0, &mut found);
        found.into_iter().collect()
    }

    /// Add what `parts` name from `at` on, which is `depth` steps below the
    /// first wildcard. Each call but one for `**` goes down a step.
    fn search(
        &self,
        at: &Path,
        parts: &[&str],
        fold_case: bool,
        depth: usize,
        found: &mut BTreeSet<PathBuf>,
    ) {
        let fixed = parts.iter().take_while(|part| !is_wildcard(part)).count();
        let (names, parts) = parts.split_at(fixed);
        let mut at = at.to_path_buf();
        at.extend(names);
        let depth = depth + names.len();
        let Some((part, rest)) = parts.split_first() else {
            if at.exists() {
                found.insert(at);
            }
            return;
        };
        if depth > MAX_DEPTH || self.is_exhausted() {
            return;
        }
        let any_depth = *part == "**";
        if any_depth {
            self.search(&at, rest, fold_case, depth, found);
        }
        for (path, is_dir) in self.entries(&at) {
            if any_depth {
                if is_dir && self.is_entered(&path) {
                    self.search(&path, parts, fold_case, depth + 1, found);
                }
                continue;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if !name.starts_with('.') && glob_matches(part, &name, fold_case) {
                self.search(&path, rest, fold_case, depth + 1, found);
            }
        }
    }
}

pub(super) fn is_wildcard(part: &str) -> bool {
    part.contains(['*', '?'])
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, files: &[&str]) {
        for file in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
    }

    #[test]
    fn a_walk_lists_the_nearest_first_and_stays_out_of_output_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(
            &root,
            &[
                "b/deep/x.c",
                "a.c",
                "b/y.c",
                ".vscode/settings.json",
                "node_modules/m.c",
                "out/harness/main.c",
            ],
        );
        let tree = Tree::new(&root, &root.join("out"));
        let mut seen = Vec::new();
        tree.walk(&root, &mut |path, is_dir| {
            seen.push((tree.display(path).replace('\\', "/"), is_dir));
        });
        let expected = [
            (".vscode", true),
            ("a.c", false),
            ("b", true),
            ("node_modules", true),
            ("out", true),
            ("b/deep", true),
            ("b/y.c", false),
            ("b/deep/x.c", false),
        ];
        assert_eq!(
            seen,
            expected.map(|(path, is_dir)| (path.to_owned(), is_dir))
        );
        assert!(!tree.is_exhausted());
    }

    #[test]
    fn a_wildcard_names_existing_paths_component_by_component() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(
            &root,
            &[
                "src/a.c",
                "src/B.C",
                "src/sub/c.c",
                "src/sub/deep/d.c",
                "libs/x/include/x.h",
                "libs/y/include/y.h",
                "libs/.z/include/z.h",
            ],
        );
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let glob = |pattern: &str, fold_case: bool| -> Vec<String> {
            tree.glob(&root.join(pattern), fold_case)
                .iter()
                .map(|path| tree.display(path).replace('\\', "/"))
                .collect()
        };
        assert_eq!(glob("src/*.c", false), ["src/a.c"]);
        assert_eq!(glob("src/*.c", true), ["src/B.C", "src/a.c"]);
        assert_eq!(
            glob("src/**/*.c", false),
            ["src/a.c", "src/sub/c.c", "src/sub/deep/d.c"]
        );
        assert_eq!(
            glob("libs/*/include", false),
            ["libs/x/include", "libs/y/include"]
        );
        assert_eq!(glob("src/a.c", false), ["src/a.c"]);
        assert!(glob("src/none*.c", false).is_empty());
    }

    /// A pattern is as long as the file it is in allows.
    #[test]
    fn a_pattern_of_many_components_ends() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(&root, &["a/a/a/x.c"]);
        let tree = Tree::new(&root, Path::new("/nowhere"));
        for (repeated, count, found) in [
            ("a/", 2, 1),
            ("a/", 20_000, 0),
            ("**/a/", 2, 1),
            ("**/a/", 20_000, 0),
            ("**/?/", 20_000, 0),
        ] {
            let pattern = format!("*/{}x.c", repeated.repeat(count));
            let paths = tree.glob(&root.join(pattern), false);
            assert_eq!(paths.len(), found, "{repeated} {count}");
        }
    }

    /// Everything one import lists counts against one limit, so a pattern with
    /// several `**`, or many folders that each name the whole tree, end.
    #[test]
    fn the_listings_of_one_import_share_a_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(&root, &["a/a/a/a/a/a/a/a/a/a/a/a/x.c", "b.c"]);
        let tree = Tree::new(&root, Path::new("/nowhere"));
        tree.entries_left.set(20);
        assert!(tree
            .glob(&root.join("**/a/**/a/**/a/**/a/**/*.h"), false)
            .is_empty());
        assert!(tree.is_exhausted());
        let mut seen = 0;
        tree.walk(&root, &mut |_, _| seen += 1);
        assert_eq!(seen, 0);
    }

    #[test]
    fn a_path_is_in_the_tree_only_after_its_links_are_followed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        write(temp.path(), &["tree/a.c", "secret.h"]);
        let tree = Tree::new(&root, Path::new("/nowhere"));
        assert!(tree.holds(&root.join("a.c")));
        assert!(!tree.holds(&root.join("../secret.h")));
        assert!(!tree.holds(&root.join("missing.c")));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path().join("secret.h"), root.join("link.h")).unwrap();
            assert!(!tree.holds(&root.join("link.h")));
        }
    }
}
