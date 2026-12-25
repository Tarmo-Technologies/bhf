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
    /// Where the names of `#include` lines are found below the `recursive`
    /// directories.
    places: HashMap<String, Places>,
    files: Vec<File>,
    file_ids: HashMap<PathBuf, usize>,
    /// The directories that headers are found through.
    needed: Vec<Needed>,
    needed_ids: HashMap<(PathBuf, bool), usize>,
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
    /// The directory below a `/**` entry it is found through, when nothing else
    /// finds it.
    through: Option<usize>,
}

/// A directory below a `/**` entry that headers are found through.
struct Needed {
    dir: PathBuf,
    /// Whether by `#include "x.h"`.
    quoted: bool,
    /// The last source that needed it.
    by: Option<usize>,
}

/// The directories one name (`gen/table.h`) is found in.
#[derive(Default)]
struct Places {
    /// For every directory that is or holds one of them, the highest: how deep
    /// it lies, and its index. Of several, the first.
    highest: HashMap<PathBuf, (usize, usize)>,
}

impl Places {
    fn add(&mut self, dir: &Path, index: usize) {
        let place = (depth(dir), index);
        for above in up_from(dir) {
            match self.highest.get_mut(above) {
                // It is no higher for the directories around that one either.
                Some(known) if *known <= place => return,
                Some(known) => *known = place,
                None => {
                    self.highest.insert(above.to_path_buf(), place);
                }
            }
        }
    }

    /// The index of the place that is the fewest steps from `from`, and of
    /// several the first. The way to it goes up to a directory around both, and
    /// down to the highest place there.
    fn nearest(&self, from: &Path) -> Option<usize> {
        let ways = up_from(from).filter_map(|above| {
            let (place, index) = self.highest.get(above)?;
            let steps = depth(from) + place - 2 * depth(above);
            Some((steps, *index))
        });
        ways.min().map(|(_, index)| index)
    }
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
            places: HashMap::new(),
            files: Vec::new(),
            file_ids: HashMap::new(),
            needed: Vec::new(),
            needed_ids: HashMap::new(),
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
                if let Some(through) = include.through {
                    let through = &mut self.needed[through];
                    let dirs = match through.quoted {
                        true => &mut needed.quoted,
                        false => &mut needed.angled,
                    };
                    let is_new = through.by.replace(source) != Some(source);
                    if is_new && dirs.len() < MAX_DIRS {
                        dirs.push(through.dir.clone());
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
                (dir.join(name), Some(self.needed_id(dir, quoted)))
            }
        };
        Some(Include {
            file: self.file_id(normalize_lexically(&path)),
            through,
        })
    }

    fn needed_id(&mut self, dir: PathBuf, quoted: bool) -> usize {
        let entry = self.needed_ids.entry((dir, quoted));
        *entry.or_insert_with_key(|(dir, quoted)| {
            self.needed.push(Needed {
                dir: dir.clone(),
                quoted: *quoted,
                by: None,
            });
            self.needed.len() - 1
        })
    }

    /// The directory below a `/**` entry in which `name` (`gen/table.h`)
    /// exists: of several, the one nearest to `from`.
    fn dir_below(&mut self, name: &str, from: &Path) -> Option<PathBuf> {
        let parts: Vec<&str> = name.split('/').filter(|part| *part != ".").collect();
        let (file, dirs) = parts.split_last()?;
        let places = self.places.entry(name_key(&parts.join("/")));
        let places = places.or_insert_with(|| {
            let holders = self.holders.get(&name_key(file)).into_iter().flatten();
            let is_below = |dir: &&Path| self.recursive.iter().any(|root| dir.starts_with(root));
            let mut places = Places::default();
            for holder in holders {
                let dir = parent_through(&self.dirs[*holder], dirs);
                if let Some(dir) = dir.filter(is_below) {
                    places.add(dir, *holder);
                }
            }
            places
        });
        let holder = places.nearest(from)?;
        parent_through(&self.dirs[holder], dirs).map(Path::to_path_buf)
    }
}

/// Where a compiler of the host looks without being told.
pub(super) fn system_dirs(host: &Host) -> Vec<PathBuf> {
    if host.platform == Platform::Windows {
        host.windows_dirs("INCLUDE")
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

fn depth(dir: &Path) -> usize {
    dir.components().count()
}

/// `dir` and the directories around it. The last one, which has no name, is
/// around all of them, as the drives of Windows have nothing else in common.
fn up_from(dir: &Path) -> impl Iterator<Item = &Path> {
    dir.ancestors().chain([Path::new("")])
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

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

    /// Of the places that are the fewest steps away, the first is taken.
    #[test]
    fn the_nearest_place_is_found_from_everywhere() {
        let names = [
            "", "a", "b", "a/a", "a/b", "b/a", "a/a/b", "a/b/a", "b/a/a", "b/b/a/a",
        ];
        let dirs = names.map(|name| Path::new("/tree").join(name));
        let distance = |a: &Path, b: &Path| {
            let common = a.components().zip(b.components());
            let common = common.take_while(|(a, b)| a == b).count();
            depth(a) + depth(b) - 2 * common
        };
        for chosen in 1_usize..1 << names.len() {
            let places: Vec<(usize, &PathBuf)> = dirs
                .iter()
                .enumerate()
                .filter(|(index, _)| chosen & (1 << index) != 0)
                .collect();
            let mut found = Places::default();
            for (index, dir) in &places {
                found.add(dir, *index);
            }
            for from in dirs
                .iter()
                .map(PathBuf::as_path)
                .chain([Path::new("/other")])
            {
                let expected = places.iter().min_by_key(|(_, dir)| distance(dir, from));
                let expected = expected.map(|(index, _)| *index);
                assert_eq!(found.nearest(from), expected, "{chosen:b} {from:?}");
            }
        }
    }

    /// A tree of many programs has as many headers of one name.
    #[test]
    fn many_headers_of_one_name_are_told_apart_at_once() {
        const PROGRAMS: usize = 3_000;
        const HEADERS: [&str; 5] = ["config", "log", "types", "util", "version"];
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        let includes = HEADERS.map(|name| format!("#include \"{name}.h\"\n"));
        for program in 0..PROGRAMS {
            let source = format!("p{program}/src/main.c");
            write(&root, &source, &includes.concat());
            for name in HEADERS {
                write(&root, &format!("p{program}/include/{name}.h"), "");
            }
        }
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let started = Instant::now();
        let mut search = HeaderSearch::new(&HOST, &tree, &[], &recursive);
        for program in 0..PROGRAMS {
            let source = root.join(format!("p{program}/src/main.c"));
            let needed = search.needed_by(&source, &[]);
            assert_eq!(
                shown(&tree, &needed.quoted),
                [format!("p{program}/include")]
            );
        }
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }

    /// The sources of a large library reach the same headers, each through the
    /// same directories.
    #[test]
    fn sources_that_reach_many_directories_are_read_at_once() {
        const DIRS: usize = 200;
        const SOURCES: usize = 100;
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        let includes = (0..DIRS).map(|dir| format!("#include <h{dir}.h>\n"));
        let includes: String = includes.collect();
        for dir in 0..DIRS {
            write(&root, &format!("lib{dir}/include/h{dir}.h"), &includes);
        }
        for source in 0..SOURCES {
            write(&root, &format!("src/{source}.c"), "#include <h0.h>\n");
        }
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let started = Instant::now();
        let mut search = HeaderSearch::new(&HOST, &tree, &[], &recursive);
        for source in 0..SOURCES {
            let source = root.join(format!("src/{source}.c"));
            let needed = search.needed_by(&source, &[]);
            assert_eq!(needed.angled.len(), MAX_DIRS);
            assert_eq!(needed.angled[1], root.join("lib1/include"));
        }
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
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

    /// `INCLUDE` may be unset, or have a separator too many. A name that is
    /// empty would stand for the directory bhf runs in, here that of the crate.
    #[test]
    fn an_empty_name_is_no_system_directory() {
        assert!(Path::new("Cargo.toml").is_file());
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(&root, "a.c", "#include <Cargo.toml>\n");
        write(&root, "inc/Cargo.toml", "");
        for include in [None, Some(""), Some(";"), Some("/none; ;\"\";")] {
            let env = |_: &str| include.map(str::to_owned);
            let host = Host {
                platform: Platform::Windows,
                env: &env,
            };
            let tree = Tree::new(&root, Path::new("/nowhere"));
            let recursive = [root.clone()];
            let mut search = HeaderSearch::new(&host, &tree, &[], &recursive);
            let needed = search.needed_by(&root.join("a.c"), &[]);
            assert_eq!(shown(&tree, &needed.angled), ["inc"], "{include:?}");
        }
    }

    /// A toolchain that a tree brings along has headers for its own compiler.
    #[test]
    fn the_headers_of_a_compiler_in_the_tree_are_left_to_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = normalize_lexically(temp.path());
        write(
            &root,
            "a.c",
            "#include <stddef.h>\n#include \"arm_acle.h\"\n#include <chip.h>\n",
        );
        for dir in [
            "tools/lib/gcc/arm-none-eabi/13.2.1/include",
            "tools/lib/clang/18/include",
            "tools/arm-none-eabi/include/c++/13.2.1",
            "tools/VC/Tools/MSVC/14.38.33130/include",
            "tools/Windows Kits/10/Include/ucrt",
        ] {
            for header in ["stddef.h", "arm_acle.h"] {
                write(&root, &format!("{dir}/{header}"), "");
            }
        }
        write(&root, "tools/arm-none-eabi/include/chip.h", "");
        let host = Host {
            platform: Platform::Windows,
            env: &|_| None,
        };
        let tree = Tree::new(&root, Path::new("/nowhere"));
        let recursive = [root.clone()];
        let mut search = HeaderSearch::new(&host, &tree, &[], &recursive);
        let needed = search.needed_by(&root.join("a.c"), &[]);
        assert_eq!(shown(&tree, &needed.quoted), [""; 0]);
        assert_eq!(
            shown(&tree, &needed.angled),
            ["tools/arm-none-eabi/include"]
        );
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
