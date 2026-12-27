// SPDX-License-Identifier: Apache-2.0

//! The files behind `bhf fuzz`'s shared-memory channels (edge coverage, value
//! profile, comparison operands). They live in `<work>/fuzz_shm/`, named for
//! the process that made them (`<pid>-<random>.shm`), and go when the run
//! does: when it ends, when SIGINT, SIGTERM or SIGHUP stops it, and, for a run
//! killed outright, when a later run in the work dir finds their process gone,
//! or with `bhf clean --all`. They were `.tmp*` files at the top of the work
//! dir, which an interrupted run left there and `clean --all` did not remove.

use std::path::{Path, PathBuf};

/// The work-dir subdirectory the shared maps live in.
pub(crate) const SHM_DIR: &str = "fuzz_shm";

/// One shared map's file, removed when this drops.
pub(crate) struct SharedMapFile {
    // Before the file goes, so that a stopping signal never unlinks a name
    // another file has taken since.
    _stopped: replay_min::interrupt::RemovedWhenStopped,
    _path: tempfile::TempPath,
}

impl SharedMapFile {
    /// A zero-filled, `bytes`-sized file in `<work_dir>/fuzz_shm/`, and its
    /// path for the child's `*_SHM` variable.
    pub(crate) fn create(work_dir: &Path, bytes: usize) -> Result<(Self, String), String> {
        let dir = work_dir.join(SHM_DIR);
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("create {}: {error}", dir.display()))?;
        remove_stale(&dir, std::process::id(), &process_alive);
        let file = tempfile::Builder::new()
            .prefix(&format!("{}-", std::process::id()))
            .suffix(".shm")
            .tempfile_in(&dir)
            .map_err(|error| format!("create harness shared map: {error}"))?;
        file.as_file()
            .set_len(bytes as u64)
            .map_err(|error| format!("size harness shared map: {error}"))?;
        Ok(Self::named(file.into_temp_path()))
    }

    /// The same at `path`, in the place of a file that is there: for a caller
    /// that keeps a harness's maps in a directory of its own.
    pub(crate) fn create_at(path: PathBuf, bytes: usize) -> Result<(Self, String), String> {
        let failed = |error| format!("create harness shared map {}: {error}", path.display());
        let file = std::fs::File::create(&path).map_err(failed)?;
        let owned = tempfile::TempPath::try_from_path(&path).map_err(failed)?;
        file.set_len(bytes as u64).map_err(failed)?;
        Ok(Self::named(owned))
    }

    fn named(path: tempfile::TempPath) -> (Self, String) {
        let value = path.to_string_lossy().into_owned();
        let file = Self {
            _stopped: replay_min::interrupt::remove_when_stopped(&path),
            _path: path,
        };
        (file, value)
    }
}

/// The pid a shared map's name says made it.
fn owner_pid(name: &str) -> Option<u32> {
    let (pid, rest) = name.split_once('-')?;
    rest.ends_with(".shm").then_some(())?;
    pid.parse().ok()
}

/// Remove the maps in `dir` whose process is gone: a run killed with SIGKILL
/// (or by the OOM killer) left them.
fn remove_stale(dir: &Path, own_pid: u32, alive: &dyn Fn(u32) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(owner_pid) else {
            continue;
        };
        if pid != own_pid && !alive(pid) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return true;
    };
    // SAFETY: signal 0 only checks that the process exists.
    let found = unsafe { libc::kill(pid, 0) } == 0;
    found || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Off Unix every map is assumed live; `bhf clean --all` removes leftovers.
#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_map_is_named_for_its_process_and_goes_when_it_drops() {
        let work = tempfile::tempdir().unwrap();
        let (map, path) = SharedMapFile::create(work.path(), 4096).unwrap();
        let path = std::path::PathBuf::from(path);
        assert_eq!(path.parent().unwrap(), work.path().join(SHM_DIR));
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(owner_pid(name), Some(std::process::id()), "{name}");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 4096);
        drop(map);
        assert!(!path.exists());
    }

    #[test]
    fn a_map_in_a_callers_directory_begins_empty_and_goes_when_it_drops() {
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("coverage_seen.shm");
        std::fs::write(&place, b"of the run before, and longer than this one").unwrap();
        let (map, path) = SharedMapFile::create_at(place.clone(), 16).unwrap();
        assert_eq!(PathBuf::from(path), place);
        assert_eq!(std::fs::read(&place).unwrap(), [0; 16]);
        drop(map);
        assert!(!place.exists());
        assert!(SharedMapFile::create_at(dir.path().join("none/such"), 16).is_err());
    }

    #[test]
    fn maps_of_a_process_that_is_gone_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["11-a.shm", "22-b.shm", "33-c.shm", "notes.txt", "44-d.bin"] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        // 22 is alive, 33 is this process, 11 is gone.
        remove_stale(dir.path(), 33, &|pid| pid == 22);
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["22-b.shm", "33-c.shm", "44-d.bin", "notes.txt"]);
    }

    #[cfg(unix)]
    #[test]
    fn this_process_is_alive() {
        assert!(process_alive(std::process::id()));
    }
}
