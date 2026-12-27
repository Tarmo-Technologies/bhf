// SPDX-License-Identifier: Apache-2.0

//! `bhf ci`'s regression replay (#318). The findings an earlier run stored,
//! in `<work>/regressions/` or a `--regressions` directory, are replayed
//! against this run's build of their harness: one that still reproduces
//! fails the gate, and one that no longer does is fixed and passes.
//!
//! A work dir a CI cache restored still holds its last run's findings in
//! `results/findings/`. They move to `regressions/` before the run, so they
//! are checked as regressions and not counted again as this run's findings.
//! Their minimized inputs also seed the run, so the engines run them first.
//! The gate fails closed: a finding with no input to replay stays where it
//! is, and one whose replay decides nothing goes back, so the gate judges
//! both as this run's findings.
//!
//! A run of a change's files builds the harnesses of those files only. What is
//! stored for another file cannot be replayed then, and says nothing about the
//! change: it stays in `regressions/` until a run looks at its file, and the
//! run reports it as out of its scope (#473).

use std::path::{Path, PathBuf};

/// The directory of a work dir's stored findings.
pub(crate) const REGRESSIONS_DIR: &str = "regressions";

/// A stored finding: its directory, id and the input it replays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Regression {
    pub(crate) dir: PathBuf,
    pub(crate) id: String,
    pub(crate) input: PathBuf,
}

/// What a run looks at: the whole tree, or the files of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    /// The changed files, relative to the tree; `None` for the whole tree.
    files: Option<Vec<PathBuf>>,
}

impl Scope {
    pub(crate) fn everything() -> Self {
        Self { files: None }
    }

    /// The `changed` files of the tree at `root`.
    pub(crate) fn of(root: &Path, changed: &[PathBuf]) -> Self {
        let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let real_root = real(root);
        let relative = |file: &PathBuf| {
            file.strip_prefix(root)
                .map(Path::to_path_buf)
                .or_else(|_| real(file).strip_prefix(&real_root).map(Path::to_path_buf))
                .unwrap_or_else(|_| file.clone())
        };
        Self {
            files: Some(changed.iter().map(relative).collect()),
        }
    }

    /// Whether the finding in `dir` is of other files than this run looks at.
    /// It names them as they were where it was found, which may be another
    /// checkout, so they are compared by their path in the tree. One that names
    /// none is not left out: the gate judges what it cannot place.
    fn leaves_out(&self, dir: &Path) -> bool {
        let Some(changed) = &self.files else {
            return false;
        };
        let named = files_of(dir);
        !named.is_empty()
            && !named
                .iter()
                .any(|file| changed.iter().any(|path| file.ends_with(path)))
    }
}

/// The source files a finding names: its target's, its sink's, those of its
/// stack and the one its evidence gives.
fn files_of(dir: &Path) -> Vec<PathBuf> {
    let Some(raw) = std::fs::read(dir.join("finding.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    else {
        return Vec::new();
    };
    let at = |pointer: &str| raw.pointer(pointer).and_then(serde_json::Value::as_str);
    let each = |pointer: &str| {
        raw.pointer(pointer)
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
    };
    let stack = each("/exception/stack").filter_map(|frame| frame.get("file")?.as_str());
    let evidence = each("/oracle/evidence")
        .filter(|entry| entry.get("key").and_then(|key| key.as_str()) == Some("source"))
        .filter_map(|entry| entry.get("value")?.as_str())
        .filter_map(results::normalize::source_evidence_file);
    [
        "/target/source_path",
        "/target/location/path",
        "/actionability/sink/file",
        "/exception/source_file",
    ]
    .into_iter()
    .filter_map(at)
    .chain(stack)
    .chain(evidence)
    .filter(|file| !file.trim().is_empty())
    .map(PathBuf::from)
    .collect()
}

/// The stored findings, as a run finds them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) to_replay: Vec<Regression>,
    /// The ids of those of files the run does not look at.
    pub(crate) out_of_scope: Vec<String>,
}

/// What replaying the stored findings came to.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Findings that reproduce against this run's build.
    pub(crate) reproduced: Vec<String>,
    /// Findings that no longer reproduce.
    pub(crate) fixed: Vec<String>,
    /// Findings replay could not decide (no harness, an unverified replay).
    pub(crate) unverified: Vec<String>,
    /// Findings of files the run did not look at, which were not replayed.
    pub(crate) out_of_scope: Vec<String>,
}

impl Outcome {
    pub(crate) fn replayed(&self) -> usize {
        self.reproduced.len() + self.fixed.len() + self.unverified.len()
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "replayed": self.replayed(),
            "reproduced": self.reproduced,
            "fixed": self.fixed,
            "unverified": self.unverified,
            "out_of_scope": self.out_of_scope,
        })
    }
}

/// The stored findings: `work_dir`'s last findings, moved into `regressions/`
/// first, those already there, and those in `extra_dirs`. Those that `scope`
/// leaves out are not to be replayed.
pub(crate) fn collect(work_dir: &Path, extra_dirs: &[PathBuf], scope: &Scope) -> Stored {
    let stored = work_dir.join(REGRESSIONS_DIR);
    let last = corpus::layout::findings_dir(work_dir);
    // What a run with another scope set aside and has no input to replay is
    // judged by one that looks at its file.
    for dir in finding_dirs(&stored) {
        if regression_in(&dir).is_none() && !scope.leaves_out(&dir) {
            move_into(&dir, &last);
        }
    }
    // A finding that still reproduces is found again by the run its input
    // seeds: one regression per root cause.
    let mut root_causes: std::collections::HashSet<String> = finding_dirs(&stored)
        .iter()
        .filter_map(|dir| root_cause(dir))
        .collect();
    for dir in finding_dirs(&last) {
        // Nothing to replay: it stays a finding the gate judges.
        if regression_in(&dir).is_none() && !scope.leaves_out(&dir) {
            continue;
        }
        if root_cause(&dir).is_some_and(|key| !root_causes.insert(key)) {
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }
        move_into(&dir, &stored);
    }
    let mut found = Stored::default();
    for root in std::iter::once(&stored).chain(extra_dirs) {
        for dir in finding_dirs(root) {
            if scope.leaves_out(&dir) {
                found.out_of_scope.extend(id_of(&dir));
                continue;
            }
            let Some(regression) = regression_in(&dir) else {
                continue;
            };
            if !found
                .to_replay
                .iter()
                .any(|known| known.id == regression.id)
            {
                found.to_replay.push(regression);
            }
        }
    }
    found
}

/// Move the finding directory `dir` into `root`. Runs number the findings that
/// have no input from zero, so a name can be another finding's there.
fn move_into(dir: &Path, root: &Path) {
    let Some(name) = dir.file_name().map(|name| name.to_string_lossy()) else {
        return;
    };
    let dest = std::iter::once(name.to_string())
        .chain((2..).map(|n| format!("{name}-{n}")))
        .map(|name| root.join(name))
        .find(|dest| !dest.exists());
    let Some(dest) = dest else { return };
    if let Err(error) = std::fs::create_dir_all(root).and_then(|()| std::fs::rename(dir, dest)) {
        bhfeprintln!(
            "bhf ci: warning: could not move {} to {}: {error}",
            dir.display(),
            root.display()
        );
    }
}

/// A finding's root cause, as the results group findings: its
/// `cluster_key_full`.
fn root_cause(dir: &Path) -> Option<String> {
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("finding.json")).ok()?).ok()?;
    raw.get("cluster_key_full")?.as_str().map(str::to_owned)
}

/// The finding directories directly under `root`, sorted.
fn finding_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|dir| dir.join("finding.json").is_file())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

/// The regression a finding directory holds: its minimized input, else its
/// testcase.
fn regression_in(dir: &Path) -> Option<Regression> {
    let input = ["min_testcase.bin", "testcase.bin"]
        .into_iter()
        .map(|name| dir.join(name))
        .find(|path| path.is_file())?;
    Some(Regression {
        dir: dir.to_path_buf(),
        id: id_of(dir)?,
        input,
    })
}

/// A finding's id, else its directory's name.
fn id_of(dir: &Path) -> Option<String> {
    std::fs::read(dir.join("finding.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|raw| raw.get("id").and_then(|id| id.as_str()).map(str::to_owned))
        .or_else(|| Some(dir.file_name()?.to_string_lossy().into_owned()))
}

/// Put each of `work_dir`'s stored findings that replay could not decide
/// back among its findings: it was not shown fixed, so the gate judges it as
/// one of this run's. A `--regressions` directory's are only reported.
pub(crate) fn keep_unverified(work_dir: &Path, regressions: &[Regression], outcome: &Outcome) {
    let stored = work_dir.join(REGRESSIONS_DIR);
    let last = corpus::layout::findings_dir(work_dir);
    for regression in regressions {
        if !outcome.unverified.contains(&regression.id) || !regression.dir.starts_with(&stored) {
            continue;
        }
        let Some(name) = regression.dir.file_name() else {
            continue;
        };
        let dest = last.join(name);
        if dest.exists() || std::fs::create_dir_all(&last).is_err() {
            continue;
        }
        if let Err(error) = std::fs::rename(&regression.dir, &dest) {
            bhfeprintln!(
                "bhf ci: warning: could not keep unreplayed {} among the findings: {error}",
                regression.dir.display()
            );
        }
    }
}

#[derive(clap::Parser)]
struct ReplayCommand {
    #[command(flatten)]
    args: crate::replay::ReplayArgs,
}

/// Replay each stored finding with `bhf replay` against the harness its
/// finding records, which this run built again: a MATCH reproduces it, a
/// MISMATCH means it no longer does.
pub(crate) fn replay(stored: &Stored) -> Outcome {
    use clap::Parser;
    let mut outcome = Outcome {
        out_of_scope: stored.out_of_scope.clone(),
        ..Outcome::default()
    };
    for regression in &stored.to_replay {
        let parsed = ReplayCommand::try_parse_from([
            std::ffi::OsStr::new("replay"),
            std::ffi::OsStr::new("--finding"),
            regression.dir.as_os_str(),
        ]);
        let code = match parsed {
            Ok(command) => crate::replay::run(command.args),
            Err(_) => 1,
        };
        let id = regression.id.clone();
        match code {
            0 => {
                bhfeprintln!("bhf ci: regression {id} still reproduces");
                outcome.reproduced.push(id);
            }
            3 => {
                bhfeprintln!("bhf ci: regression {id} no longer reproduces: fixed");
                outcome.fixed.push(id);
            }
            _ => {
                bhfeprintln!("bhf ci: regression {id} could not be replayed (exit {code})");
                outcome.unverified.push(id);
            }
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(root: &Path, id: &str, minimized: bool) -> PathBuf {
        let dir = root.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("finding.json"),
            serde_json::json!({ "id": id, "cluster_key_full": format!("key-{id}") }).to_string(),
        )
        .unwrap();
        std::fs::write(dir.join("testcase.bin"), b"long input").unwrap();
        if minimized {
            std::fs::write(dir.join("min_testcase.bin"), b"x").unwrap();
        }
        dir
    }

    /// A restored work dir's last findings become its regressions, and are
    /// no longer this run's findings; each replays its minimized input.
    #[test]
    fn a_restored_work_dirs_findings_become_its_regressions() {
        let work = tempfile::tempdir().unwrap();
        let last = corpus::layout::findings_dir(work.path());
        finding(&last, "F-0000-aaaa", true);
        let extra = tempfile::tempdir().unwrap();
        finding(extra.path(), "F-0001-bbbb", false);
        // The same finding in both places is one regression.
        finding(extra.path(), "F-0000-aaaa", false);

        let regressions = collect(
            work.path(),
            &[extra.path().to_path_buf()],
            &Scope::everything(),
        )
        .to_replay;
        let ids: Vec<&str> = regressions.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["F-0000-aaaa", "F-0001-bbbb"]);
        assert!(!last.join("F-0000-aaaa").exists());
        let stored = work.path().join(REGRESSIONS_DIR).join("F-0000-aaaa");
        assert_eq!(regressions[0].dir, stored);
        assert_eq!(regressions[0].input, stored.join("min_testcase.bin"));
        assert_eq!(
            regressions[1].input,
            extra.path().join("F-0001-bbbb/testcase.bin")
        );
        // A second run finds them where the first left them.
        assert_eq!(
            collect(work.path(), &[], &Scope::everything())
                .to_replay
                .len(),
            1
        );

        // The run the regression seeded found its bug again: the second
        // finding of that root cause is not kept beside the first.
        let again = finding(&last, "F-0002-aaaa", false);
        let raw = serde_json::json!({ "id": "F-0002-aaaa", "cluster_key_full": "key-F-0000-aaaa" });
        std::fs::write(again.join("finding.json"), raw.to_string()).unwrap();
        let regressions = collect(work.path(), &[], &Scope::everything()).to_replay;
        assert_eq!(regressions.len(), 1, "{regressions:?}");
        assert!(!again.exists());
        assert!(!work
            .path()
            .join(REGRESSIONS_DIR)
            .join("F-0002-aaaa")
            .exists());
    }

    fn finding_in(root: &Path, id: &str, raw: serde_json::Value, input: bool) -> PathBuf {
        let dir = root.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let mut raw = raw;
        raw["id"] = id.into();
        raw["cluster_key_full"] = format!("key-{id}").into();
        std::fs::write(dir.join("finding.json"), raw.to_string()).unwrap();
        if input {
            std::fs::write(dir.join("testcase.bin"), b"input").unwrap();
        }
        dir
    }

    /// A run of a change's files builds no harness of another file, so what is
    /// stored for one is neither replayed nor judged (#473): it stays stored,
    /// also without an input, until a run looks at its file again.
    #[test]
    fn what_is_stored_for_files_out_of_scope_waits_for_a_run_that_has_them() {
        let work = tempfile::tempdir().unwrap();
        let last = corpus::layout::findings_dir(work.path());
        let stored = work.path().join(REGRESSIONS_DIR);
        let at = |file: &str| serde_json::json!({ "target": { "source_path": file } });
        finding_in(&last, "F-0000-aaaa", at("/old/checkout/src/a.c"), true);
        finding_in(&last, "F-0001-bbbb", at("/old/checkout/src/b.c"), true);
        finding_in(&last, "F-CAP-0000", at("/old/checkout/src/b.c"), false);
        // The harness is of another file, but the bug is in one that changed.
        let mut elsewhere = at("/old/checkout/src/b.c");
        elsewhere["exception"]["stack"] =
            serde_json::json!([{ "function": "f", "file": "/old/checkout/src/a.c", "line": 3 }]);
        finding_in(&last, "F-0002-cccc", elsewhere, true);
        // Nothing says what file it is of: it is judged.
        finding_in(&last, "F-0003-dddd", serde_json::json!({}), true);

        let root = Path::new("/new/checkout");
        let changed = [root.join("src/a.c")];
        let scope = Scope::of(root, &changed);
        let found = collect(work.path(), &[], &scope);
        let ids: Vec<&str> = found.to_replay.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["F-0000-aaaa", "F-0002-cccc", "F-0003-dddd"]);
        assert_eq!(found.out_of_scope, ["F-0001-bbbb", "F-CAP-0000"]);
        assert!(stored.join("F-0001-bbbb/finding.json").is_file());
        assert!(stored.join("F-CAP-0000/finding.json").is_file());
        assert!(finding_dirs(&last).is_empty(), "none is this run's");

        // A run of the whole tree replays the one and judges the other.
        let found = collect(work.path(), &[], &Scope::everything());
        assert_eq!(found.to_replay.len(), 4, "{found:?}");
        assert!(found.out_of_scope.is_empty(), "{found:?}");
        assert!(last.join("F-CAP-0000/finding.json").is_file());
        assert!(!stored.join("F-CAP-0000").exists());
    }

    /// The gate fails closed: a finding with no input to replay stays among
    /// the findings, and a stored one replay could not decide goes back.
    #[test]
    fn findings_replay_cannot_decide_stay_findings() {
        let work = tempfile::tempdir().unwrap();
        let last = corpus::layout::findings_dir(work.path());
        let bare = last.join("BF-0001");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::write(bare.join("finding.json"), r#"{"id":"BF-0001"}"#).unwrap();
        finding(&last, "F-0000-aaaa", false);
        finding(&last, "F-0001-bbbb", false);
        let extra = tempfile::tempdir().unwrap();
        finding(extra.path(), "F-0002-cccc", false);

        let regressions = collect(
            work.path(),
            &[extra.path().to_path_buf()],
            &Scope::everything(),
        )
        .to_replay;
        let ids: Vec<&str> = regressions.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["F-0000-aaaa", "F-0001-bbbb", "F-0002-cccc"]);
        assert!(bare.join("finding.json").is_file(), "no input: not moved");

        let outcome = Outcome {
            reproduced: Vec::new(),
            fixed: vec!["F-0000-aaaa".to_owned()],
            unverified: vec!["F-0001-bbbb".to_owned(), "F-0002-cccc".to_owned()],
            out_of_scope: Vec::new(),
        };
        keep_unverified(work.path(), &regressions, &outcome);
        assert!(last.join("F-0001-bbbb/finding.json").is_file());
        assert!(!work
            .path()
            .join(REGRESSIONS_DIR)
            .join("F-0001-bbbb")
            .exists());
        assert!(
            !last.join("F-0000-aaaa").exists(),
            "a fixed one stays stored"
        );
        assert!(
            !last.join("F-0002-cccc").exists(),
            "a --regressions one is reported only"
        );
        assert!(extra.path().join("F-0002-cccc/finding.json").is_file());
    }
}
