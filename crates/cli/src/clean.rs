// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, clap::Args)]
pub struct CleanArgs {
    /// Path to the bhf work directory.
    pub work_dir: PathBuf,

    /// Remove build outputs.
    #[arg(long)]
    pub build: bool,

    /// Remove compiler caches and scratch files, and keep the findings,
    /// reports, corpora, generated harness source, result checkpoints and the
    /// final harness executables that replays use.
    #[arg(long)]
    pub compact: bool,

    /// Remove corpus and queue data.
    #[arg(long)]
    pub corpus: bool,

    /// Remove generated reports.
    #[arg(long)]
    pub reports: bool,

    /// Remove results/ (findings, indexes, static/ and sbom/ reports) and legacy findings paths.
    #[arg(long)]
    pub findings: bool,

    /// Remove every work-directory subtree bhf writes.
    #[arg(long)]
    pub all: bool,
}

pub fn run(args: CleanArgs) -> i32 {
    if !args.work_dir.is_dir() {
        bhfeprintln!("work directory not found: {}", args.work_dir.display());
        return 3;
    }

    let targets = clean_targets(&args);
    if targets.is_empty() && !args.compact {
        println!("no clean scope selected");
        return 0;
    }

    if (args.compact || args.build) && !args.all {
        match crate::auto::storage::compact_work_dir(&args.work_dir) {
            Ok(result) => println!(
                "compacted {}: reclaimed {} from {} disposable path(s); findings and replay binaries preserved",
                args.work_dir.display(),
                crate::auto::storage::human_bytes(result.reclaimed_bytes()),
                result.removed_paths,
            ),
            Err(error) => {
                bhfeprintln!("compact {}: {error}", args.work_dir.display());
                return 1;
            }
        }
    }

    for relative in targets {
        let path = args.work_dir.join(relative);
        match remove_owned_path(&args.work_dir, relative) {
            Ok(RemoveOutcome::Removed) => println!("removed {}", path.display()),
            Ok(RemoveOutcome::Missing) => {}
            Err(error) => {
                bhfeprintln!("clean {}: {error}", path.display());
                return 1;
            }
        }
    }
    if args.all {
        for name in legacy_shared_maps(&args.work_dir) {
            let path = args.work_dir.join(&name);
            match fs::remove_file(&path) {
                Ok(()) => println!("removed {}", path.display()),
                Err(error) => {
                    bhfeprintln!("clean {}: {error}", path.display());
                    return 1;
                }
            }
        }
    }

    0
}

/// The shared-map files an older `bhf fuzz` made at the top of the work dir
/// (`.tmp` and six letters or digits, tempfile's names), which an interrupted
/// run left there. Today's live in `fuzz_shm/`.
fn legacy_shared_maps(work_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(work_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix(".tmp").is_some_and(|rest| {
                rest.len() == 6 && rest.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
        })
        .collect();
    names.sort();
    names
}

fn clean_targets(args: &CleanArgs) -> Vec<&'static str> {
    if args.all {
        return vec![
            "build",
            "corpus",
            "queue",
            "reports",
            "auto",
            "harnesses",
            "generated_harnesses",
            "generated_stubs",
            "fake_corba",
            "src_instrumented",
            "results",
            "findings",
            "FINDINGS.md",
            "findings.csv",
            "fuzz_runs",
            "fuzz_scratch",
            "fuzz_inputs",
            "fuzz_shm",
            "fuzz_campaigns",
            "afl_out",
            "afl_qemu_out",
            "capsules",
            "env-capsules",
            "events",
            "java-build-cache",
            crate::object_cache::DIR,
            "sbom",
            "static-scan",
            "vcs_recovery",
            "c_compat.mk",
            "cxx_compat.mk",
            "cxx_dialect.txt",
            "cxx_dialects",
            "discovery-cache.json",
            results::migrate::LEGACY_CORPUS_DIR,
            "probe",
        ];
    }

    let mut targets = Vec::new();
    if args.build {
        targets.push("build");
    }
    if args.corpus {
        targets.push("corpus");
        targets.push("queue");
    }
    if args.reports {
        targets.push("reports");
        targets.push("results/report");
    }
    if args.findings {
        targets.push("results");
        targets.push("findings");
        targets.push("FINDINGS.md");
        targets.push("findings.csv");
        targets.push("auto/findings.csv");
    }
    targets
}

enum RemoveOutcome {
    Removed,
    Missing,
}

fn remove_owned_path(work_dir: &Path, relative: &str) -> std::io::Result<RemoveOutcome> {
    let relative_path = Path::new(relative);
    let mut ancestor = work_dir.to_path_buf();
    let components = relative_path.components().collect::<Vec<_>>();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        ancestor.push(component.as_os_str());
        let metadata = match fs::symlink_metadata(&ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RemoveOutcome::Missing);
            }
            Err(error) => return Err(error),
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            // The selected work directory itself may be an explicit symlink
            // alias, but no path component beneath it may redirect cleanup.
            return Ok(RemoveOutcome::Missing);
        }
    }

    let path = work_dir.join(relative_path);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RemoveOutcome::Missing);
        }
        Err(error) => return Err(error),
    };

    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(RemoveOutcome::Removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_args(work_dir: PathBuf) -> CleanArgs {
        CleanArgs {
            work_dir,
            build: false,
            compact: false,
            corpus: false,
            reports: false,
            findings: false,
            all: true,
        }
    }

    #[test]
    fn all_includes_root_level_caches_and_auto_generated_state() {
        let args = all_args(PathBuf::from("/tmp/work"));
        let targets = clean_targets(&args);
        for expected in [
            "auto",
            "src_instrumented",
            "fake_corba",
            "generated_harnesses",
            "FINDINGS.md",
            "findings.csv",
            "c_compat.mk",
            "cxx_compat.mk",
            "cxx_dialect.txt",
            "cxx_dialects",
            "discovery-cache.json",
            "fuzz_inputs",
            "fuzz_shm",
            "object-cache",
            "corpus-legacy",
            "probe",
        ] {
            assert!(
                targets.contains(&expected),
                "missing clean target {expected}"
            );
        }
    }

    #[test]
    fn all_removes_owned_files_and_directories_but_not_siblings() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let sibling = temp.path().join("source-kept");
        std::fs::create_dir_all(work.join("src_instrumented")).unwrap();
        std::fs::write(work.join("src_instrumented/stale.ads"), "stale").unwrap();
        std::fs::write(work.join("cxx_dialect.txt"), "gnu++03").unwrap();
        std::fs::write(work.join("discovery-cache.json"), "{}").unwrap();
        std::fs::write(work.join("FINDINGS.md"), "findings").unwrap();
        std::fs::write(work.join("findings.csv"), "id\n").unwrap();
        std::fs::write(&sibling, "source").unwrap();

        assert_eq!(run(all_args(work.clone())), 0);
        assert!(!work.join("src_instrumented").exists());
        assert!(!work.join("cxx_dialect.txt").exists());
        assert!(!work.join("discovery-cache.json").exists());
        assert!(!work.join("FINDINGS.md").exists());
        assert!(!work.join("findings.csv").exists());
        assert!(sibling.is_file());
    }

    #[test]
    fn compact_preserves_findings_reports_corpus_and_replay_binary() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        std::fs::create_dir_all(work.join("harnesses/H/incrate/target/debug")).unwrap();
        std::fs::create_dir_all(work.join("findings/F-1")).unwrap();
        std::fs::create_dir_all(work.join("corpus/H/queue")).unwrap();
        std::fs::create_dir_all(work.join("auto")).unwrap();
        std::fs::write(work.join("harnesses/H/incrate/target/debug/cache"), "cache").unwrap();
        std::fs::write(work.join("harnesses/H/main"), "binary").unwrap();
        std::fs::write(work.join("findings/F-1/finding.json"), "{}").unwrap();
        std::fs::write(work.join("corpus/H/queue/seed"), "seed").unwrap();
        std::fs::write(work.join("auto/run.json"), "{}").unwrap();

        assert_eq!(
            run(CleanArgs {
                work_dir: work.clone(),
                build: false,
                compact: true,
                corpus: false,
                reports: false,
                findings: false,
                all: false,
            }),
            0
        );
        assert!(!work.join("harnesses/H/incrate/target").exists());
        assert!(work.join("harnesses/H/main").is_file());
        assert!(work.join("findings/F-1/finding.json").is_file());
        assert!(work.join("corpus/H/queue/seed").is_file());
        assert!(work.join("auto/run.json").is_file());
    }

    #[test]
    fn findings_scope_removes_primary_and_compatibility_indexes() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        std::fs::create_dir_all(work.join("findings/F-1")).unwrap();
        std::fs::create_dir_all(work.join("auto")).unwrap();
        std::fs::write(work.join("findings/F-1/finding.json"), "{}").unwrap();
        std::fs::write(work.join("FINDINGS.md"), "findings").unwrap();
        std::fs::write(work.join("findings.csv"), "id\n").unwrap();
        std::fs::write(work.join("auto/findings.csv"), "id\n").unwrap();
        std::fs::write(work.join("auto/run.json"), "{}").unwrap();

        assert_eq!(
            run(CleanArgs {
                work_dir: work.clone(),
                build: false,
                compact: false,
                corpus: false,
                reports: false,
                findings: true,
                all: false,
            }),
            0
        );
        assert!(!work.join("findings").exists());
        assert!(!work.join("FINDINGS.md").exists());
        assert!(!work.join("findings.csv").exists());
        assert!(!work.join("auto/findings.csv").exists());
        assert!(work.join("auto/run.json").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn findings_cleanup_does_not_follow_auto_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("findings.csv"), "external sentinel").unwrap();
        symlink(&outside, work.join("auto")).unwrap();

        assert_eq!(
            run(CleanArgs {
                work_dir: work,
                build: false,
                compact: false,
                corpus: false,
                reports: false,
                findings: true,
                all: false,
            }),
            0
        );
        assert_eq!(
            std::fs::read(outside.join("findings.csv")).unwrap(),
            b"external sentinel"
        );
    }

    #[cfg(unix)]
    #[test]
    fn findings_cleanup_accepts_explicit_work_root_alias() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let alias = temp.path().join("work-alias");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("findings.csv"), "id\n").unwrap();
        symlink(&work, &alias).unwrap();

        assert!(matches!(
            remove_owned_path(&alias, "findings.csv").unwrap(),
            RemoveOutcome::Removed
        ));
        assert!(!work.join("findings.csv").exists());
    }

    #[cfg(unix)]
    #[test]
    fn all_unlinks_leaf_symlink_without_removing_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let work = temp.path().join("work");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), "keep").unwrap();
        symlink(&outside, work.join("auto")).unwrap();

        assert_eq!(run(all_args(work.clone())), 0);
        assert!(!work.join("auto").exists());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn findings_flag_removes_results_and_legacy_names() {
        let mut args = all_args(PathBuf::from("/w"));
        args.all = false;
        args.findings = true;
        let targets = clean_targets(&args);
        assert!(targets.contains(&"results"));
        assert!(targets.contains(&"findings") && targets.contains(&"FINDINGS.md"));
    }

    #[test]
    fn reports_flag_removes_results_report_but_not_results() {
        let mut args = all_args(PathBuf::from("/w"));
        args.all = false;
        args.reports = true;
        let targets = clean_targets(&args);
        assert!(targets.contains(&"results/report"));
        assert!(!targets.contains(&"results"));
    }

    #[test]
    fn all_removes_the_shared_maps_an_older_fuzz_run_left_at_the_top() {
        let work = tempfile::tempdir().unwrap();
        for name in [
            ".tmpAb12Cd",
            ".tmpzzzzzz",
            ".tmp",
            ".tmpTooLong1",
            "notes.tmpabc",
        ] {
            fs::write(work.path().join(name), b"").unwrap();
        }
        fs::create_dir(work.path().join(".tmpDir123")).unwrap();
        assert_eq!(
            legacy_shared_maps(work.path()),
            [".tmpAb12Cd", ".tmpzzzzzz"]
        );
        assert_eq!(run(all_args(work.path().to_path_buf())), 0);
        assert!(!work.path().join(".tmpAb12Cd").exists());
        assert!(work.path().join(".tmpTooLong1").exists());
        assert!(work.path().join(".tmpDir123").is_dir());
    }
}
