// SPDX-License-Identifier: Apache-2.0

//! Directories in the system's temporary directory for files that bhf loads or
//! links later, which every user of the host can write to.

use std::path::Path;

/// `<what>-<user>`: the name of such a directory, which each user of the host
/// has one of.
#[cfg(unix)]
pub(crate) fn name(what: &str) -> String {
    format!("{what}-{}", user())
}

/// The temporary directory is the user's own.
#[cfg(not(unix))]
pub(crate) fn name(what: &str) -> String {
    what.to_owned()
}

#[cfg(unix)]
fn user() -> libc::uid_t {
    // SAFETY: geteuid(2) reads the process's own credentials and cannot fail.
    unsafe { libc::geteuid() }
}

/// Create `dir` for this user alone, unless it is there. Whether it is
/// [`is_private`] then.
pub(crate) fn ready(dir: &Path) -> bool {
    // One that cannot be made is not there.
    let _ = create(dir);
    is_private(dir)
}

#[cfg(unix)]
fn create(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir(dir)
}

/// Whether `dir` is a real directory (not a symbolic link) owned by this user
/// with no permissions for its group or others. Anyone else who could write
/// there could plant what bhf loads into every harness or links into it, or
/// swap it after bhf made it, so such a directory is never used.
#[cfg(unix)]
pub(crate) fn is_private(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(dir).is_ok_and(|meta| {
        meta.file_type().is_dir() && meta.uid() == user() && meta.mode() & 0o077 == 0
    })
}

#[cfg(not(unix))]
pub(crate) fn is_private(dir: &Path) -> bool {
    dir.is_dir()
}
