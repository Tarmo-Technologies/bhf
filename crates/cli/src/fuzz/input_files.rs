// SPDX-License-Identifier: Apache-2.0

//! What is left of the files of a target that takes the path of one.
//!
//! bhf's C driver makes them in a directory in memory (`bhf_files_take` in
//! `c_runtime/bhf_driver.c`), with whatever the target writes beside them, and empties
//! it after each input. A process that crashes or is killed leaves it as it is, for the
//! next one to empty. The last of a run has none, and what it left would take the host's
//! memory until another harness runs.

use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Empties the directories that no process is at work in, when it is dropped: declared
/// before what runs a harness, it is dropped after it.
pub(super) struct ClearedUp;

impl Drop for ClearedUp {
    fn drop(&mut self) {
        for root in ["/dev/shm", "/tmp"] {
            clear_up(Path::new(root));
        }
    }
}

fn clear_up(root: &Path) {
    // SAFETY: getuid(2) takes nothing and cannot fail.
    let user = unsafe { libc::getuid() };
    for n in 0..256 {
        let dir = root.join(format!("bhf_in-{user}-{n:03}"));
        let held = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&dir);
        // A process takes the first that is free, and none is ever removed.
        let Ok(held) = held else {
            break;
        };
        if !held.metadata().is_ok_and(|found| found.uid() == user) {
            continue;
        }
        // SAFETY: flock(2) on a descriptor that is open until the end of this turn, and
        // with it the lock. A process at work there has it.
        if unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            continue;
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let _ = match entry.file_type() {
                Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(path),
                _ => std::fs::remove_file(path),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn what_a_process_that_is_gone_left_goes() {
        let root = tempfile::tempdir().unwrap();
        // SAFETY: as above.
        let user = unsafe { libc::getuid() };
        let dir = |n: usize| root.path().join(format!("bhf_in-{user}-{n:03}"));
        for n in 0..3 {
            fs::create_dir_all(dir(n).join("unpacked/deeper")).unwrap();
            fs::write(dir(n).join("00000011.out"), "text").unwrap();
            fs::write(dir(n).join("unpacked/deeper/file"), "text").unwrap();
        }
        let other = root.path().join("another_directory");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("file"), "text").unwrap();
        std::os::unix::fs::symlink(&other, dir(0).join("link")).unwrap();

        // A process is at work in the second.
        let at_work = fs::File::open(dir(1)).unwrap();
        // SAFETY: as above.
        assert_eq!(
            unsafe { libc::flock(at_work.as_raw_fd(), libc::LOCK_EX) },
            0
        );
        clear_up(root.path());
        let left = |dir: &Path| fs::read_dir(dir).unwrap().count();
        assert_eq!([left(&dir(0)), left(&dir(1)), left(&dir(2))], [0, 2, 0]);
        assert_eq!(left(&other), 1, "what a link leads to stays");
        drop(at_work);
        clear_up(root.path());
        assert_eq!(left(&dir(1)), 0);
    }
}
