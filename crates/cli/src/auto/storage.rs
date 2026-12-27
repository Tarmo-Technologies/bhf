// SPDX-License-Identifier: Apache-2.0

//! Work-directory accounting and removal of disposable auto-harness artifacts.
//!
//! Findings, reports, corpora, generated harness sources, and the final replayable
//! harness executable are durable outputs. Compiler caches are not: once a final
//! harness has been linked, retaining a private Cargo `target/` tree per target can
//! consume hundreds of MiB for every Rust candidate.

use super::layout::harness_dir;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

pub(crate) const DEFAULT_MAX_WORK_DIR_MIB: u64 = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompactResult {
    pub(crate) before_bytes: u64,
    pub(crate) after_bytes: u64,
    pub(crate) removed_paths: usize,
}

impl CompactResult {
    pub(crate) fn reclaimed_bytes(self) -> u64 {
        self.before_bytes.saturating_sub(self.after_bytes)
    }
}

/// A campaign-wide output ceiling.
///
/// Walking the whole work directory takes longer with every target that has
/// written to it, so between two walks the directories of the finished targets
/// are added up instead. The check is serialized because parallel workers finish
/// concurrently; without the lock they would all walk the same potentially large
/// work tree at once.
pub(crate) struct WorkDirBudget {
    max_bytes: u64,
    exhausted: AtomicBool,
    last_bytes: AtomicU64,
    growth: Mutex<Growth>,
}

/// What finished targets have added since the work directory was last measured.
struct Growth {
    /// The bytes that were left up to the ceiling then.
    room: u64,
    /// The bytes that the kept objects took then.
    objects: u64,
    bytes: u64,
    targets: usize,
}

impl Growth {
    /// The most targets that finish between two measurements.
    const MAX_TARGETS: usize = 100;

    fn since(measured: u64, max_bytes: u64, objects: u64) -> Self {
        Self {
            room: max_bytes.saturating_sub(measured),
            objects,
            bytes: 0,
            targets: 0,
        }
    }

    /// Count a finished target, with the kept objects taking `objects` bytes,
    /// and say whether the directory has to be measured again. The sum leaves
    /// out what a target writes elsewhere (its findings) and the targets still
    /// running, so it may use up only half of the room.
    fn add(&mut self, bytes: u64, objects: u64) -> bool {
        self.bytes = self.bytes.saturating_add(bytes);
        self.targets += 1;
        let grown = self
            .bytes
            .saturating_add(objects.saturating_sub(self.objects));
        grown >= self.room / 2 || self.targets >= Self::MAX_TARGETS
    }
}

impl WorkDirBudget {
    pub(crate) fn new(work_dir: &Path, max_mib: u64) -> std::io::Result<Self> {
        let max_bytes = max_mib.saturating_mul(1024 * 1024);
        let bytes = measure(work_dir, max_bytes)?;
        let objects = object_bytes(work_dir)?;
        Ok(Self {
            max_bytes,
            exhausted: AtomicBool::new(max_bytes > 0 && bytes >= max_bytes),
            last_bytes: AtomicU64::new(bytes),
            growth: Mutex::new(Growth::since(bytes, max_bytes, objects)),
        })
    }

    /// Count what a target wrote after it has been persisted, and re-measure the
    /// work directory when it is time to. Returns true once the ceiling has been
    /// reached. A value of zero disables the cap.
    pub(crate) fn checkpoint(&self, work_dir: &Path, harness_id: &str) -> std::io::Result<bool> {
        if self.max_bytes == 0 || self.exhausted() {
            return Ok(self.exhausted());
        }
        let harness = work_dir_size_bytes(&harness_dir(work_dir, harness_id))?;
        let corpus = work_dir_size_bytes(&work_dir.join("corpus").join(harness_id))?;
        let objects = object_bytes(work_dir)?;
        let mut growth = self.growth.lock().unwrap_or_else(|p| p.into_inner());
        if self.exhausted() {
            return Ok(true);
        }
        if !growth.add(harness.saturating_add(corpus), objects) {
            return Ok(false);
        }
        let bytes = measure(work_dir, self.max_bytes)?;
        *growth = Growth::since(bytes, self.max_bytes, object_bytes(work_dir)?);
        self.last_bytes.store(bytes, Ordering::SeqCst);
        if bytes >= self.max_bytes {
            self.exhausted.store(true, Ordering::SeqCst);
        }
        Ok(self.exhausted())
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::SeqCst)
    }

    /// The size of the work directory when it was last measured.
    pub(crate) fn last_bytes(&self) -> u64 {
        self.last_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn max_bytes(&self) -> u64 {
        self.max_bytes
    }
}

fn object_bytes(work_dir: &Path) -> std::io::Result<u64> {
    work_dir_size_bytes(&work_dir.join(crate::object_cache::DIR))
}

/// The size of the work directory. The kept objects only save time, so they are
/// removed before they would make it reach the ceiling.
fn measure(work_dir: &Path, max_bytes: u64) -> std::io::Result<u64> {
    let bytes = work_dir_size_bytes(work_dir)?;
    if max_bytes == 0 || bytes < max_bytes {
        return Ok(bytes);
    }
    crate::object_cache::give_way(work_dir);
    work_dir_size_bytes(work_dir)
}

/// Remove compiler caches that are never needed to replay or explain a completed
/// auto-harness. This also repairs work directories produced by releases that
/// retained one Cargo target tree per Rust harness.
pub(crate) fn compact_build_caches(work_dir: &Path) -> std::io::Result<CompactResult> {
    let before_bytes = work_dir_size_bytes(work_dir)?;
    let mut removed_paths = 0;
    for harness_root in [work_dir.join("harnesses"), work_dir.join("auto")] {
        // The selected work directory may itself be a user-chosen symlink
        // alias. Never follow a symlink below that boundary while discovering
        // owned harness directories.
        if !is_real_directory(&harness_root) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(harness_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let harness = entry.path();
            if !is_real_directory(&harness) {
                continue;
            }
            for target in [
                harness.join("rust_harness").join("target"),
                harness.join("incrate").join("target"),
            ] {
                if !is_real_directory(target.parent().expect("target has a parent")) {
                    continue;
                }
                if remove_directory_if_owned(&target)? {
                    removed_paths += 1;
                }
            }
        }
    }
    let after_bytes = work_dir_size_bytes(work_dir)?;
    Ok(CompactResult {
        before_bytes,
        after_bytes,
        removed_paths,
    })
}

/// Whether `path` is a directory itself, not a link to one.
pub(crate) fn is_real_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// User-requested compaction additionally clears scratch space. It deliberately
/// retains findings, reports, corpora, result.json checkpoints, generated source,
/// and final harness executables.
pub(crate) fn compact_work_dir(work_dir: &Path) -> std::io::Result<CompactResult> {
    let before_bytes = work_dir_size_bytes(work_dir)?;
    let build = compact_build_caches(work_dir)?;
    let mut removed_paths = build.removed_paths;
    if crate::object_cache::remove(work_dir)? {
        removed_paths += 1;
    }
    for scratch in ["fuzz_scratch", "fuzz_inputs", "events"] {
        if remove_directory_if_owned(&work_dir.join(scratch))? {
            removed_paths += 1;
        }
    }
    let after_bytes = work_dir_size_bytes(work_dir)?;
    Ok(CompactResult {
        before_bytes,
        after_bytes,
        removed_paths,
    })
}

fn remove_directory_if_owned(path: &Path) -> std::io::Result<bool> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        std::fs::remove_dir_all(path)?;
    } else {
        std::fs::remove_file(path)?;
    }
    Ok(true)
}

/// Allocated size, without following symlinks. On Unix this uses filesystem block
/// counts (so sparse files do not cause a false quota trip); other platforms use
/// logical file length.
pub(crate) fn work_dir_size_bytes(root: &Path) -> std::io::Result<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut total = 0_u64;
    let mut pending = vec![PathBuf::from(root)];
    while let Some(path) = pending.pop() {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            // Parallel builders can unlink an intermediate between read_dir and
            // metadata. It no longer consumes space, so skipping it is exact.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        total = total.saturating_add(allocated_bytes(&metadata));
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            let entries = match std::fs::read_dir(&path) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                match entry {
                    Ok(entry) => pending.push(entry.path()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(total)
}

#[cfg(unix)]
fn allocated_bytes(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn allocated_bytes(metadata: &std::fs::Metadata) -> u64 {
    metadata.len()
}

pub(crate) fn human_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_removes_rust_targets_but_preserves_evidence_and_replay_binary() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let harness = work.join("harnesses/H-RUST");
        std::fs::create_dir_all(harness.join("incrate/target/debug")).unwrap();
        std::fs::create_dir_all(harness.join("rust_harness/target/debug")).unwrap();
        std::fs::create_dir_all(work.join("findings/F-1")).unwrap();
        std::fs::write(harness.join("incrate/target/debug/cache"), vec![0_u8; 8192]).unwrap();
        std::fs::write(
            harness.join("rust_harness/target/debug/cache"),
            vec![0_u8; 8192],
        )
        .unwrap();
        std::fs::write(harness.join("main"), "replay").unwrap();
        std::fs::write(harness.join("result.json"), "{}").unwrap();
        std::fs::write(work.join("findings/F-1/finding.json"), "{}").unwrap();

        let result = compact_work_dir(work).unwrap();
        assert_eq!(result.removed_paths, 2);
        assert!(!harness.join("incrate/target").exists());
        assert!(!harness.join("rust_harness/target").exists());
        assert!(harness.join("main").is_file());
        assert!(harness.join("result.json").is_file());
        assert!(work.join("findings/F-1/finding.json").is_file());
        assert!(result.after_bytes < result.before_bytes);
    }

    #[test]
    fn budget_zero_is_disabled_and_positive_budget_trips() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("large"), vec![0_u8; 2 * 1024 * 1024]).unwrap();
        let disabled = WorkDirBudget::new(temp.path(), 0).unwrap();
        assert!(!disabled.checkpoint(temp.path(), "H-1").unwrap());
        let bounded = WorkDirBudget::new(temp.path(), 1).unwrap();
        assert!(bounded.exhausted());
    }

    /// Run a sweep under a ceiling of `max_mib` whose targets each write
    /// `files` (a path, `ID` standing for the target, and KiB). Returns how many
    /// targets it took to reach the ceiling, how often the whole directory was
    /// measured, and the size it had in the end.
    fn sweep_to_the_ceiling(max_mib: u64, files: &[(&str, usize)]) -> (usize, usize, u64) {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let budget = WorkDirBudget::new(work, max_mib).unwrap();
        let mut measured = 0;
        for target in 1..10_000 {
            let id = format!("H-{target}");
            for (path, kib) in files {
                let path = work.join(path.replace("ID", &id));
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, vec![1_u8; kib * 1024]).unwrap();
            }
            let before = budget.last_bytes();
            let full = budget.checkpoint(work, &id).unwrap();
            measured += usize::from(budget.last_bytes() != before);
            assert_eq!(full, budget.exhausted());
            if full {
                assert_eq!(budget.last_bytes(), work_dir_size_bytes(work).unwrap());
                return (target, measured, budget.last_bytes());
            }
        }
        panic!("the ceiling was not noticed");
    }

    /// A sweep stops at its ceiling although the whole directory is measured
    /// only a few times on the way.
    #[test]
    fn the_ceiling_is_kept_without_measuring_everything_for_each_target() {
        let (targets, measured, bytes) = sweep_to_the_ceiling(
            16,
            &[
                ("harnesses/ID/main", 48),
                ("corpus/ID/queue/1", 12),
                ("results/findings/F-ID/finding.json", 8),
            ],
        );
        assert!(targets > 150, "{targets}");
        assert!(measured < 20, "measured {measured} times");
        let ceiling = 16 * 1024 * 1024;
        assert!(
            (ceiling..ceiling + ceiling / 50).contains(&bytes),
            "{bytes}"
        );
    }

    /// What targets write outside their own directories counts too, a hundred
    /// targets later at the most.
    #[test]
    fn output_outside_the_target_directories_reaches_the_ceiling() {
        let (targets, measured, _) =
            sweep_to_the_ceiling(8, &[("results/findings/F-ID/finding.json", 64)]);
        let ceiling_reached_at = 8 * 1024 / 72;
        assert!(
            (ceiling_reached_at..=ceiling_reached_at + 100).contains(&targets),
            "{targets}"
        );
        assert!(measured <= 2, "measured {measured} times");
    }

    /// The kept objects count towards the ceiling, but it is they that go when
    /// it is reached, not the rest of the sweep.
    #[test]
    fn kept_objects_give_way_before_the_ceiling_stops_a_sweep() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let objects = work.join(crate::object_cache::DIR).join("units");
        let write = |path: PathBuf, mib: usize| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, vec![1_u8; mib * 1024 * 1024]).unwrap();
        };
        let budget = WorkDirBudget::new(work, 8).unwrap();
        write(work.join("harnesses/H-1/main"), 3);
        write(objects.join("a.o"), 4);
        assert!(!budget.checkpoint(work, "H-1").unwrap());
        assert!(objects.join("a.o").is_file(), "7 of 8 MiB");
        write(objects.join("b.o"), 2);
        assert!(!budget.checkpoint(work, "H-2").unwrap());
        assert!(!objects.join("a.o").exists() && !objects.join("b.o").exists());
        assert!(budget.last_bytes() < 4 * 1024 * 1024);

        write(work.join("harnesses/H-3/main"), 6);
        assert!(budget.checkpoint(work, "H-3").unwrap());

        write(objects.join("c.o"), 1);
        assert!(WorkDirBudget::new(work, 8).unwrap().exhausted());
        assert!(!objects.join("c.o").exists());
        write(objects.join("d.o"), 1);
        assert_eq!(compact_work_dir(work).unwrap().removed_paths, 1);
        assert!(!objects.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_ceiling_removes_nothing_behind_a_symlink() {
        use std::os::unix::fs::symlink;

        let cache = Path::new(crate::object_cache::DIR);
        for linked in [cache.to_path_buf(), cache.join("units")] {
            let temp = tempfile::tempdir().unwrap();
            let (work, outside) = (temp.path().join("work"), temp.path().join("outside"));
            let kept = [outside.join("part.o"), outside.join("units/part.o")];
            std::fs::create_dir_all(outside.join("units")).unwrap();
            for file in &kept {
                std::fs::write(file, "keep").unwrap();
            }
            let link = work.join(linked);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(&outside, &link).unwrap();
            std::fs::write(work.join("large"), vec![1_u8; 2 << 20]).unwrap();

            assert!(WorkDirBudget::new(&work, 1).unwrap().exhausted());
            assert!(kept.iter().all(|file| file.is_file()), "{link:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn compaction_does_not_follow_symlinked_ancestors_and_unlinks_leaf_alias() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(outside.join("H/incrate/target")).unwrap();
        std::fs::write(outside.join("H/incrate/target/sentinel"), "keep").unwrap();
        std::fs::create_dir_all(work.join("harnesses")).unwrap();
        symlink(&outside, work.join("auto")).unwrap();
        symlink(outside.join("H"), work.join("harnesses/H")).unwrap();

        // A user-selected work root alias is accepted; only symlinks below it
        // are treated as boundaries during discovery.
        let work_alias = temp.path().join("work-alias");
        symlink(&work, &work_alias).unwrap();
        compact_build_caches(&work_alias).unwrap();
        assert_eq!(
            std::fs::read(outside.join("H/incrate/target/sentinel")).unwrap(),
            b"keep"
        );

        let outside_roots = temp.path().join("outside-roots");
        std::fs::create_dir_all(outside_roots.join("incrate/target")).unwrap();
        std::fs::create_dir_all(outside_roots.join("rust_harness/target")).unwrap();
        std::fs::write(outside_roots.join("incrate/target/sentinel"), "keep").unwrap();
        std::fs::write(outside_roots.join("rust_harness/target/sentinel"), "keep").unwrap();
        let rust_harness = work.join("harnesses/RUST/rust_harness");
        std::fs::create_dir_all(rust_harness.parent().unwrap()).unwrap();
        symlink(outside_roots.join("rust_harness"), &rust_harness).unwrap();
        let incrate = work.join("harnesses/INCRATE/incrate");
        std::fs::create_dir_all(incrate.parent().unwrap()).unwrap();
        symlink(outside_roots.join("incrate"), &incrate).unwrap();
        compact_build_caches(&work).unwrap();
        assert_eq!(
            std::fs::read(outside_roots.join("incrate/target/sentinel")).unwrap(),
            b"keep"
        );
        assert_eq!(
            std::fs::read(outside_roots.join("rust_harness/target/sentinel")).unwrap(),
            b"keep"
        );

        let outside_harnesses = temp.path().join("outside-harnesses");
        std::fs::create_dir_all(outside_harnesses.join("H/incrate/target")).unwrap();
        std::fs::write(outside_harnesses.join("H/incrate/target/sentinel"), "keep").unwrap();
        let root_alias_work = temp.path().join("root-alias-work");
        std::fs::create_dir_all(&root_alias_work).unwrap();
        symlink(&outside_harnesses, root_alias_work.join("harnesses")).unwrap();
        compact_build_caches(&root_alias_work).unwrap();
        assert_eq!(
            std::fs::read(outside_harnesses.join("H/incrate/target/sentinel")).unwrap(),
            b"keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn compaction_unlinks_a_symlinked_cache_leaf_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let outside = temp.path().join("outside-target");
        let cache = work.join("harnesses/H/incrate/target");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), "keep").unwrap();
        symlink(&outside, &cache).unwrap();

        assert_eq!(compact_build_caches(&work).unwrap().removed_paths, 1);
        assert!(!cache.exists());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"keep");
    }
}
