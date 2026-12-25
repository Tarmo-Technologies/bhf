// SPDX-License-Identifier: Apache-2.0

//! A compile database, read once and searched by source file.
//!
//! Discovery asks for the flags of every C and C++ file, and each harness
//! build for those of its sources. A database with a row for every source of a
//! project is therefore searched as often as it has rows, and the sources
//! would be read as often as the project has headers.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result};

use super::{
    compile_command_source_path, direct_project_includes, extract_compile_database_flags,
    include_dirs_from_compile_flags, is_c_family_header, is_c_or_cpp_translation_unit,
    normalized_path_key, path_distance, CompileCommandEntry, BUILD_CONTEXT_LDFLAG_PREFIX,
};

pub(super) struct CompileDatabase {
    pub entries: Vec<CompileCommandEntry>,
    /// What bhf's own imports add to each row.
    imported: Vec<ImportedRow>,
    /// The first row of each source file.
    by_source: HashMap<String, usize>,
    /// The rows of the sources that include a header themselves.
    by_header: OnceLock<HashMap<String, Vec<usize>>>,
}

/// What a row has beside its compile command in a database that one of `bhf
/// auto`'s imports writes.
#[derive(Debug, Default, serde::Deserialize)]
struct ImportedRow {
    /// The import libraries the row's project links.
    #[serde(default)]
    bhf_link_libraries: Vec<String>,
    /// The build file that describes the source too, when the row only has
    /// what that may lack.
    bhf_adds_to: Option<String>,
    /// Whether the command is made of the settings of an editor, which may
    /// lack macros the build of the source defines.
    #[serde(default)]
    bhf_is_supposed: bool,
}

/// What tells one state of a file from the next.
type Stamp = (u64, Option<SystemTime>);

static OPEN: LazyLock<Mutex<HashMap<PathBuf, Opened>>> = LazyLock::new(Mutex::default);

struct Opened {
    stamp: Stamp,
    database: Arc<CompileDatabase>,
}

impl CompileDatabase {
    /// The database at `path`, read again only when the file has changed.
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let reading = || format!("read compile database {}", path.display());
        let meta = std::fs::metadata(path).with_context(reading)?;
        let stamp = (meta.len(), meta.modified().ok());
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(opened) = open.get(path).filter(|opened| opened.stamp == stamp) {
            return Ok(opened.database.clone());
        }
        let bytes = std::fs::read(path).with_context(reading)?;
        let database = Self::parse(&bytes)
            .with_context(|| format!("parse compile database {}", path.display()))?;
        let database = Arc::new(database);
        let opened = Opened {
            stamp,
            database: database.clone(),
        };
        open.insert(path.to_path_buf(), opened);
        Ok(database)
    }

    fn parse(bytes: &[u8]) -> serde_json::Result<Self> {
        let entries: Vec<CompileCommandEntry> = serde_json::from_slice(bytes)?;
        let mut by_source = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            by_source
                .entry(normalized_path_key(&compile_command_source_path(entry)))
                .or_insert(index);
        }
        Ok(Self {
            entries,
            imported: serde_json::from_slice(bytes).unwrap_or_default(),
            by_source,
            by_header: OnceLock::new(),
        })
    }

    /// The row that says how `source` is compiled: its own, or for a header
    /// that of a translation unit.
    pub fn row_for(&self, source: &Path) -> Option<usize> {
        let including = || is_c_family_header(source).then(|| self.row_including(source));
        self.row_of(source).or_else(|| including().flatten())
    }

    /// The compile flags of `row`, with the libraries it links in a database
    /// that is bhf's own import.
    pub fn flags_of(&self, row: usize, is_import: bool) -> Vec<String> {
        let entry = &self.entries[row];
        let mut flags = extract_compile_database_flags(entry, &compile_command_source_path(entry));
        let libraries = self.imported.get(row).filter(|_| is_import);
        // `-lws2_32`: clang's MSVC driver and bhf-cl both pass it to the linker
        // as `ws2_32.lib`, found through `LIB`; a bare `ws2_32.lib` would be
        // read as a file in the harness dir.
        flags.extend(
            libraries
                .into_iter()
                .flat_map(|row| &row.bhf_link_libraries)
                .filter(|name| crate::auto::build_probe::is_plain_library_name(name))
                .map(|name| format!("{BUILD_CONTEXT_LDFLAG_PREFIX}-l{}", &name[..name.len() - 4])),
        );
        flags
    }

    /// Whether `row`, of bhf's own import, only adds to what a build file says.
    pub fn is_addition(&self, row: usize) -> bool {
        let imported = self.imported.get(row);
        imported.is_some_and(|row| row.bhf_adds_to.is_some())
    }

    /// Whether `row`, of bhf's own import, may lack macros of its source.
    pub fn is_supposed(&self, row: usize) -> bool {
        let imported = self.imported.get(row);
        imported.is_some_and(|row| row.bhf_is_supposed)
    }

    /// The row that compiles `source`.
    fn row_of(&self, source: &Path) -> Option<usize> {
        self.by_source.get(&normalized_path_key(source)).copied()
    }

    /// The row of the translation unit that directly includes `header`.
    /// Compile databases almost never contain header rows, so exact-only lookup
    /// discarded precisely the flags non-self-contained legacy headers need.
    /// The association stays conservative (direct include evidence only), and
    /// of several units the nearest is taken.
    fn row_including(&self, header: &Path) -> Option<usize> {
        let by_header = self.by_header.get_or_init(|| self.rows_by_header());
        let rows = by_header.get(&normalized_path_key(header))?;
        rows.iter().copied().min_by_key(|row| {
            let owner = compile_command_source_path(&self.entries[*row]);
            (path_distance(&owner, header), normalized_path_key(&owner))
        })
    }

    fn rows_by_header(&self) -> HashMap<String, Vec<usize>> {
        let mut rows: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, entry) in self.entries.iter().enumerate() {
            for header in headers_included_by(entry) {
                let including = rows.entry(header).or_default();
                if including.last() != Some(&index) {
                    including.push(index);
                }
            }
        }
        rows
    }
}

/// Whether one of the compile `databases` says how `source` is compiled.
pub(crate) fn has_compile_command(databases: &[PathBuf], source: &Path) -> bool {
    databases.iter().any(|path| {
        CompileDatabase::open(path).is_ok_and(|database| database.row_for(source).is_some())
    })
}

/// The project headers the source of `entry` includes itself, by path key.
fn headers_included_by(entry: &CompileCommandEntry) -> Vec<String> {
    let owner = compile_command_source_path(entry);
    if !is_c_or_cpp_translation_unit(&owner) || !owner.is_file() {
        return Vec::new();
    }
    let Ok(source) = crate::source_text::read_source_text(&owner) else {
        return Vec::new();
    };
    let flags = extract_compile_database_flags(entry, &owner);
    let mut include_dirs: Vec<PathBuf> =
        owner.parent().map(Path::to_path_buf).into_iter().collect();
    for dir in include_dirs_from_compile_flags(&flags) {
        if !include_dirs.contains(&dir) {
            include_dirs.push(dir);
        }
    }
    direct_project_includes(&source, &include_dirs)
        .iter()
        .flat_map(|spelling| include_dirs.iter().map(move |dir| dir.join(spelling)))
        .filter(|header| header.is_file())
        .map(|header| normalized_path_key(&header))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_database(path: &Path, dir: &Path, sources: &[&str]) {
        let rows: Vec<serde_json::Value> = sources
            .iter()
            .map(|source| {
                serde_json::json!({
                    "directory": dir,
                    "file": source,
                    "arguments": ["cc", format!("-DFROM={source}"), "-Iinc", "-c", source],
                })
            })
            .collect();
        std::fs::write(path, serde_json::to_vec(&rows).unwrap()).unwrap();
    }

    /// The sources are read for the first header and not for each: the answers
    /// stay when the sources are gone.
    #[test]
    fn a_header_belongs_to_the_nearest_source_that_includes_it() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        for sub in ["a", "b/deep", "inc"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("inc/both.h"), "").unwrap();
        std::fs::write(dir.join("a/own.h"), "").unwrap();
        std::fs::write(dir.join("a/unused.h"), "").unwrap();
        std::fs::write(
            dir.join("a/x.c"),
            "#include \"both.h\"\n#include \"own.h\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("b/deep/y.c"), "#include \"both.h\"\n").unwrap();
        let path = dir.join("db.json");
        write_database(&path, dir, &["b/deep/y.c", "a/x.c"]);
        let database = CompileDatabase::open(&path).unwrap();
        assert_eq!(database.row_including(&dir.join("inc/both.h")), Some(1));
        std::fs::remove_file(dir.join("a/x.c")).unwrap();
        std::fs::remove_file(dir.join("b/deep/y.c")).unwrap();
        assert_eq!(database.row_including(&dir.join("inc/both.h")), Some(1));
        assert_eq!(database.row_including(&dir.join("a/own.h")), Some(1));
        assert_eq!(database.row_including(&dir.join("a/unused.h")), None);
    }

    #[test]
    fn a_database_is_read_again_when_it_changes() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        for source in ["a.c", "b.c"] {
            std::fs::write(dir.join(source), "").unwrap();
        }
        let path = dir.join("db.json");
        write_database(&path, dir, &["a.c"]);
        let first = CompileDatabase::open(&path).unwrap();
        assert!(Arc::ptr_eq(&first, &CompileDatabase::open(&path).unwrap()));
        assert_eq!(first.row_of(&dir.join("./a.c")), Some(0));
        assert_eq!(first.row_of(&dir.join("b.c")), None);
        write_database(&path, dir, &["a.c", "b.c", "a.c"]);
        let second = CompileDatabase::open(&path).unwrap();
        assert_eq!(second.row_of(&dir.join("a.c")), Some(0), "the first of two");
        assert_eq!(second.row_of(&dir.join("b.c")), Some(1));
        std::fs::write(&path, "{").unwrap();
        assert!(CompileDatabase::open(&path).is_err());
    }
}
