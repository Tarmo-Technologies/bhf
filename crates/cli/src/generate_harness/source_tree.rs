// SPDX-License-Identifier: Apache-2.0

//! The tree that a source is of, which says how its harness is built and is not
//! to bring the programs for that.

use std::path::{Path, PathBuf};

/// The tree of `source`: the one that `bhf auto` scans; without that the one
/// under version control, or with the compile database, that holds `source`; and
/// the working directory when neither is known.
pub(super) fn tree_of(source: &Path) -> PathBuf {
    if let Some(scanned) = std::env::var_os("BHF_SCAN_ROOT").filter(|root| !root.is_empty()) {
        return real(Path::new(&scanned));
    }
    let source = real(source);
    let dirs = || source.ancestors().skip(1);
    let versioned = dirs().find(|dir| {
        let marks = [".git", ".hg", ".svn"];
        marks.iter().any(|mark| dir.join(mark).exists())
    });
    let configured = dirs().find(|dir| super::compile_databases_in(dir).next().is_some());
    // One of them holds the other: a vendored project has a database of its own.
    let outer = [versioned, configured]
        .into_iter()
        .flatten()
        .min_by_key(|dir| dir.components().count());
    outer.map_or_else(|| real(Path::new(".")), Path::to_path_buf)
}

/// Whether `path` is in `tree`, which [`tree_of`] gave.
pub(super) fn holds(tree: &Path, path: &Path) -> bool {
    real(path).starts_with(tree)
}

/// Where `path` really is, as far as it exists.
fn real(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let normal = super::normalize_path(&absolute);
    let mut missing = Vec::new();
    let mut existing = normal.as_path();
    loop {
        if let Ok(found) = existing.canonicalize() {
            return missing
                .iter()
                .rev()
                .fold(found, |path, name| path.join(name));
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            return normal;
        };
        missing.push(name.to_owned());
        existing = parent;
    }
}
