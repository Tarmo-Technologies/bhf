// SPDX-License-Identifier: Apache-2.0

//! The include directories a `/**` entry stands for.
//!
//! `${workspaceFolder}/**` names every directory of a tree: too many for a
//! command line, and in an order in which the `config.h` of one program hides
//! that of another. The C/C++ extension reduces the list to the directories
//! the `#include` lines of the sources need, and so does this module, for each
//! source on its own: it follows the source's includes from header to header
//! and keeps the directory of each one that nothing else finds.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::tree::Tree;
use super::{Host, Platform};
use crate::auto::msbuild_import::{normalize_lexically, slash_text};
use crate::generate_harness::is_c_or_cpp_translation_unit;

/// How many files are read to follow the includes of one folder's sources.
const MAX_FILES_READ: usize = 100_000;
/// How many files one source may reach.
const MAX_REACHED: usize = 5_000;
/// How many directories one source may need.
const MAX_DIRS: usize = 64;

/// The directories a source's includes need, in the order they are met.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NeededDirs {
    /// Those of `#include "x.h"`.
    pub quoted: Vec<PathBuf>,
    /// Those of `#include <x.h>`.
    pub angled: Vec<PathBuf>,
}

/// Finds the include directories of one folder's sources.
pub(super) struct HeaderSearch<'a> {
    tree: &'a Tree,
    /// Directories searched as they are, without those below them.
    plain: &'a [PathBuf],
    /// Directories searched with all those below them.
    recursive: &'a [PathBuf],
    /// Where the compiler looks without being told.
    system: Vec<PathBuf>,
    /// The directories that hold a file, nearest to a `recursive` one first.
    dirs: Vec<PathBuf>,
    /// The indices in `dirs` of those that hold a file of a name.
    holders: HashMap<String, Vec<usize>>,
    files: Vec<File>,
    file_ids: HashMap<PathBuf, usize>,
}

struct File {
    path: PathBuf,
    /// What its `#include` lines name, once it was read.
    includes: Option<Rc<[Include]>>,
    /// The last source that reached it.
    reached_from: Option<usize>,
    /// Whether a translation unit asked about has an `#include` of it.
    is_included: bool,
}

/// One `#include`, resolved.
struct Include {
    file: usize,
    /// The directory of a `/**` entry it is found through, when nothing else
    /// finds it.
    through: Option<PathBuf>,
    quoted: bool,
}

impl<'a> HeaderSearch<'a> {
    pub(super) fn new(
        host: &Host,
        tree: &'a Tree,
        plain: &'a [PathBuf],
        recursive: &'a [PathBuf],
    ) -> Self {
        let mut search = Self {
            tree,
            plain,
            recursive,
            system: system_dirs(host),
            dirs: Vec::new(),
            holders: HashMap::new(),
            files: Vec::new(),
            file_ids: HashMap::new(),
        };
        for root in recursive {
            tree.walk(root, &mut |path, is_dir| {
                if !is_dir {
                    search.add_holder(path);
                }
            });
        }
        search
    }

    fn add_holder(&mut self, file: &Path) {
        let (Some(name), Some(dir)) = (file.file_name(), file.parent()) else {
            return;
        };
        if is_compilers_own(dir) {
            return;
        }
        if self.dirs.last().is_none_or(|last| last != dir) {
            self.dirs.push(dir.to_path_buf());
        }
        self.holders
            .entry(name_key(&name.to_string_lossy()))
            .or_default()
            .push(self.dirs.len() - 1);
    }

    /// The file an `#include "name"` in a file of `from` names.
    pub(super) fn find(&mut self, name: &str, from: &Path) -> Option<PathBuf> {
        let found = self.resolve(&name.replace('\\', "/"), true, from)?;
        Some(self.files[found.file].path.clone())
    }

    /// The directories below the `/**` entries that `source` needs when it is
    /// compiled after the `forced` headers.
    pub(super) fn needed_by(&mut self, source: &Path, forced: &[PathBuf]) -> NeededDirs {
        let mut needed = NeededDirs::default();
        let is_unit = is_c_or_cpp_translation_unit(source);
        let source = self.file_id(source.to_path_buf());
        let mut queue: VecDeque<usize> = forced
            .iter()
            .map(|header| self.file_id(header.clone()))
            .chain([source])
            .collect();
        for file in &queue {
            self.files[*file].reached_from = Some(source);
        }
        let mut reached = queue.len();
        while let Some(file) = queue.pop_front() {
            for include in self.includes_of(file).iter() {
                if let Some(dir) = &include.through {
                    let dirs = if include.quoted {
                        &mut needed.quoted
                    } else {
                        &mut needed.angled
                    };
                    if !dirs.contains(dir) && dirs.len() < MAX_DIRS {
                        dirs.push(dir.clone());
                    }
                }
                let header = &mut self.files[include.file];
                header.is_included |= is_unit && file == source;
                if reached < MAX_REACHED && header.reached_from != Some(source) {
                    header.reached_from = Some(source);
                    reached += 1;
                    queue.push_back(include.file);
                }
            }
        }
        needed
    }

    /// Whether a translation unit asked about has an `#include` of `header`: a
    /// search of the database for the header then finds the entry of the unit.
    pub(super) fn is_included(&self, header: &Path) -> bool {
        self.file_ids
            .get(header)
            .is_some_and(|id| self.files[*id].is_included)
    }

    fn file_id(&mut self, path: PathBuf) -> usize {
        *self.file_ids.entry(path).or_insert_with_key(|path| {
            self.files.push(File {
                path: path.clone(),
                includes: None,
                reached_from: None,
                is_included: false,
            });
            self.files.len() - 1
        })
    }

    fn includes_of(&mut self, file: usize) -> Rc<[Include]> {
        if let Some(known) = &self.files[file].includes {
            return known.clone();
        }
        let path = self.files[file].path.clone();
        let text = if self.files.len() < MAX_FILES_READ && self.may_read(&path) {
            crate::source_text::read_source_text(&path).unwrap_or_default()
        } else {
            String::new()
        };
        let from = path.parent().unwrap_or(Path::new(""));
        let includes: Rc<[Include]> = crate::repro_lane::include_directives(&text)
            .into_iter()
            .filter_map(|(name, quoted)| self.resolve(&name.replace('\\', "/"), quoted, from))
            .collect();
        self.files[file].includes = Some(includes.clone());
        includes
    }

    /// A header is read when it lies in the tree or in a directory the
    /// configuration names. Opening what is no regular file may never end.
    fn may_read(&self, file: &Path) -> bool {
        let mut named = self.plain.iter().chain(self.recursive);
        file.is_file() && (self.tree.holds(file) || named.any(|dir| file.starts_with(dir)))
    }

    /// The file that an `#include` of `name` in a file of `from` names, or
    /// `None` when it is the compiler's own or not here at all.
    fn resolve(&mut self, name: &str, quoted: bool, from: &Path) -> Option<Include> {
        let beside = quoted.then_some(from);
        let plain = beside
            .into_iter()
            .chain(self.plain.iter().map(PathBuf::as_path))
            .map(|dir| dir.join(name))
            .find(|path| path.is_file());
        let (path, through) = match plain {
            Some(path) => (path, None),
            // The compiler's `<string.h>` goes before one the tree also has.
            None if !quoted && self.system.iter().any(|dir| dir.join(name).is_file()) => {
                return None
            }
            None => {
                let dir = self.dir_below(name, from)?;
                (dir.join(name), Some(dir))
            }
        };
        Some(Include {
            file: self.file_id(normalize_lexically(&path)),
            through,
            quoted,
        })
    }

    /// The directory below a `/**` entry in which `name` (`gen/table.h`)
    /// exists: of several, the one nearest to `from`.
    fn dir_below(&self, name: &str, from: &Path) -> Option<PathBuf> {
        let parts: Vec<&str> = name.split('/').filter(|part| *part != ".").collect();
        let (file, dirs) = parts.split_last()?;
        self.holders
            .get(&name_key(file))?
            .iter()
            .filter_map(|holder| parent_through(&self.dirs[*holder], dirs))
            .filter(|dir| self.recursive.iter().any(|root| dir.starts_with(root)))
            .min_by_key(|dir| distance(dir, from))
            .map(Path::to_path_buf)
    }
}

/// Where a compiler of the host looks without being told.
pub(super) fn system_dirs(host: &Host) -> Vec<PathBuf> {
    if host.platform == Platform::Windows {
        let dirs = (host.env)("INCLUDE").unwrap_or_default();
        dirs.split(';').map(PathBuf::from).collect()
    } else {
        vec!["/usr/include".into(), "/usr/local/include".into()]
    }
}

/// Whether `dir` belongs to one compiler, which finds it by itself. Another
/// compiler that is told of it finds the wrong `stddef.h` or `vector`.
pub(super) fn is_compilers_own(dir: &Path) -> bool {
    let path = format!("{}/", slash_text(dir).to_ascii_lowercase());
    [
        "/include/c++/",
        "/lib/gcc/",
        "/lib/clang/",
        "/vc/tools/msvc/",
        "/windows kits/",
    ]
    .iter()
    .any(|part| path.contains(part))
}

/// File names compare as they do on this host.
fn name_key(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

/// The directory whose sub-directory `dirs` is `holder`.
fn parent_through<'p>(holder: &'p Path, dirs: &[&str]) -> Option<&'p Path> {
    dirs.iter().rev().try_fold(holder, |dir, expected| {
        let name = dir.file_name()?.to_string_lossy();
        (name_key(&name) == name_key(expected)).then(|| dir.parent())?
    })
}

/// How many steps lead from one directory to the other.
fn distance(a: &Path, b: &Path) -> usize {
    let common = a
        .components()
        .zip(b.components())
        .take_while(|(a, b)| a == b)
        .count();
    a.components().count() + b.components().count() - 2 * common
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Host = Host {
        platform: Platform::Linux,
        env: &|_| None,
    };

    fn write(root: &Path, file: &str, text: &str) {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn shown(tree: &Tree, dirs: &[PathBuf]) -> Vec<String> {
        dirs.iter()
            .map(|dir| tree.display(dir).replace('\\', "/"))
            .collect()
    }

    /// The directory of a header is found however deep it lies: the one that
    /// `lib/api.h` is spelled from, not the one that holds `api.h`. What a
    /// header includes counts, and what is found anyway needs no directory.
    #[test]
    fn a_source_needs_the_directories_its_includes_are_found_through() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(
            &root,
            "src/a.c",
            "#include <none.h>\n#include \"own.h\"\n# include <lib/api.h>\n#include \"plain.h\"\n",
        );
        write(&root, "src/own.h", "");
        write(&root, "inc/plain.h", "#include \"deep.h\"\n");
        write(
            &root,
            "vendor/lib-1.2/inc/lib/api.h",
            "#include \"types.h\"\n",
        );
        write(&root, "vendor/lib-1.2/inc/lib/types.h", "");
        write(&root, "gen/x/y/deep.h", "#include \"src/a.c\"\n");
        write(&root, "other/unused.h", "");
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let plain = [root.join("inc")];
        let recursive = [root.clone()];
        let mut search = HeaderSearch::new(&HOST, &tree, &plain, &recursive);
        let needed = search.needed_by(&root.join("src/a.c"), &[]);
        assert_eq!(shown(&tree, &needed.angled), ["vendor/lib-1.2/inc"]);
        assert_eq!(shown(&tree, &needed.quoted), ["gen/x/y", "."]);
        assert_eq!(
            search.needed_by(&root.join("other/unused.h"), &[]),
            NeededDirs::default()
        );
    }

    /// Two programs with a `config.h` each get their own.
    #[test]
    fn the_nearest_of_several_headers_is_taken() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        for program in ["one", "two"] {
            let source = format!("{program}/src/main.c");
            write(&root, &source, "#include \"config.h\"\n");
            write(&root, &format!("{program}/include/config.h"), "");
        }
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let mut search = HeaderSearch::new(&HOST, &tree, &[], &recursive);
        for program in ["one", "two"] {
            let needed = search.needed_by(&root.join(program).join("src/main.c"), &[]);
            assert_eq!(shown(&tree, &needed.quoted), [format!("{program}/include")]);
        }
    }

    /// A copy of a system header in the tree does not stand in for `<x.h>`,
    /// and does for `"x.h"`, which names the project's.
    #[test]
    fn a_system_header_is_the_compilers_unless_it_is_quoted() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(&temp.path().join("tree"));
        write(&root, "a.c", "#include <std.h>\n");
        write(&root, "b.c", "#include \"std.h\"\n");
        write(&root, "libc/std.h", "");
        write(temp.path(), "system/std.h", "");
        let system = temp.path().join("system").display().to_string();
        let env = |name: &str| (name == "INCLUDE").then(|| format!("/none;{system}"));
        let host = Host {
            platform: Platform::Windows,
            env: &env,
        };
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let mut search = HeaderSearch::new(&host, &tree, &[], &recursive);
        assert_eq!(
            search.needed_by(&root.join("a.c"), &[]),
            NeededDirs::default()
        );
        let needed = search.needed_by(&root.join("b.c"), &[]);
        assert_eq!(shown(&tree, &needed.quoted), ["libc"]);
    }

    /// An include that leaves the tree is not followed: the file is not the
    /// scanned project's.
    #[test]
    fn a_file_out_of_the_tree_is_not_read() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(&temp.path().join("tree"));
        write(&root, "a.c", "#include \"../outside.h\"\n");
        write(&root, "inc/found.h", "");
        write(temp.path(), "outside.h", "#include \"found.h\"\n");
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let mut search = HeaderSearch::new(&HOST, &tree, &[], &recursive);
        assert_eq!(
            search.needed_by(&root.join("a.c"), &[]),
            NeededDirs::default()
        );
    }
}
