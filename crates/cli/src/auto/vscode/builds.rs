// SPDX-License-Identifier: Apache-2.0

//! What the builds of the tree say of its sources. That goes before the
//! settings of the editor, which have nothing to say of a source in a compile
//! database, and only add to a file that describes a build.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::tree::Tree;
use crate::auto::build_probe::build_file_in;
use crate::generate_harness::{
    compile_databases_in, has_compile_command, is_c_family_header, project_compile_database,
};

/// The builds of the tree, looked up once for each directory.
pub(super) struct Builds<'t> {
    tree: &'t Tree,
    databases: HashMap<PathBuf, Rc<[PathBuf]>>,
    files: HashMap<PathBuf, Option<Rc<str>>>,
}

impl<'t> Builds<'t> {
    pub(super) fn new(tree: &'t Tree) -> Self {
        Self {
            tree,
            databases: HashMap::new(),
            files: HashMap::new(),
        }
    }

    /// Whether a compile database says how `source` is compiled.
    pub(super) fn compile(&mut self, source: &Path) -> bool {
        let databases = self.databases_around(source.parent().unwrap_or(source));
        has_compile_command(&databases, source)
    }

    /// The file that describes how `source` is built, as reports name it: of
    /// several around it, the outermost in the tree. A header without one is
    /// built with the sources of a compile database around it, which may reach
    /// it through other headers only.
    pub(super) fn file_for(&mut self, source: &Path) -> Option<Rc<str>> {
        let file = self.file_for_dir(source.parent()?);
        if file.is_some() || !is_c_family_header(source) {
            return file;
        }
        let databases = self.databases_around(source.parent()?);
        Some(self.tree.display(databases.first()?).into())
    }

    /// The compile databases of the builds around `dir`, the first to ask
    /// first.
    fn databases_around(&mut self, dir: &Path) -> Rc<[PathBuf]> {
        if let Some(known) = self.databases.get(dir) {
            return known.clone();
        }
        let others = match dir.parent() {
            Some(parent) => self.databases_around(parent),
            None => project_compile_database().into_iter().collect(),
        };
        let found = compile_databases_in(dir).chain(others.iter().cloned());
        let found: Rc<[PathBuf]> = found.collect();
        self.databases.insert(dir.to_path_buf(), found.clone());
        found
    }

    fn file_for_dir(&mut self, dir: &Path) -> Option<Rc<str>> {
        if let Some(known) = self.files.get(dir) {
            return known.clone();
        }
        let parent = dir.parent().filter(|_| dir != self.tree.root());
        let found = parent
            .and_then(|parent| self.file_for_dir(parent))
            .or_else(|| Some(self.tree.display(&build_file_in(dir)?).into()));
        self.files.insert(dir.to_path_buf(), found.clone());
        found
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::write;
    use super::*;
    use crate::auto::msbuild_import::normalize_lexically;
    use crate::generate_harness::PROJECT_COMPILE_DB_ENV;

    /// Every reader of the variable passes over a database that is not there,
    /// so this one may be named while other tests run.
    #[test]
    fn a_database_that_is_not_there_is_no_build() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(&root, "a.h", "");
        let tree = Tree::new(&root, Path::new("/nowhere"));
        std::env::set_var(PROJECT_COMPILE_DB_ENV, root.join("gone.json"));
        let build = Builds::new(&tree).file_for(&root.join("a.h"));
        std::env::remove_var(PROJECT_COMPILE_DB_ENV);
        assert_eq!(build, None);
    }

    #[test]
    fn a_source_belongs_to_the_builds_around_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(&root, "lib/meson.build", "");
        write(&root, "lib/src/CMakeLists.txt", "");
        write(&root, "lib/src/a.c", "#include \"a.h\"\n");
        write(&root, "lib/src/a.h", "");
        write(&root, "docs/Makefile", "");
        write(&root, "app/b.c", "#include \"b.h\"\n");
        write(&root, "app/b.h", "#include \"deep.h\"\n");
        write(&root, "app/deep.h", "");
        let row = |dir: &str, file: &str| {
            serde_json::json!([{
                "directory": root.join(dir), "file": file, "arguments": ["cc", "-c", file]
            }])
            .to_string()
        };
        write(&root, "lib/compile_commands.json", &row("lib/src", "a.c"));
        write(&root, "app/build/compile_commands.json", &row("app", "b.c"));
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let mut builds = Builds::new(&tree);
        let mut file_for = |file: &str| {
            builds
                .file_for(&root.join(file))
                .map(|file| file.to_string())
        };
        assert_eq!(file_for("lib/src/a.c").as_deref(), Some("lib/meson.build"));
        assert_eq!(file_for("docs/x.c").as_deref(), Some("docs/Makefile"));
        assert_eq!(file_for("app/c.c"), None);
        assert_eq!(
            file_for("app/deep.h").as_deref(),
            Some("app/build/compile_commands.json")
        );
        assert_eq!(file_for("main.c"), None);
        assert_eq!(file_for("main.h"), None);
        for (file, expected) in [
            ("lib/src/a.c", true),
            ("lib/src/a.h", true),
            ("lib/src/b.c", false),
            ("app/b.h", true),
            ("app/deep.h", false),
        ] {
            assert_eq!(builds.compile(&root.join(file)), expected, "{file}");
        }
    }
}
