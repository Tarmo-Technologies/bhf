// SPDX-License-Identifier: Apache-2.0

//! Harnesses that the settings of an editor keep from being built.
//!
//! The settings describe a project to an editor, for the compiler it is built
//! with: that of a microcontroller has keywords, macros and headers which no
//! compiler of this host takes. A harness that does not build with them is
//! built once more without, so that they cost no target.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::Result;

use super::attempt::{AttemptResult, Outcome};
use super::candidate::Candidate;
use super::cli::build_error_brief;
use crate::generate_harness::{watching_settings, without_settings};
use crate::terminal_text::terminal_safe;

/// The sources with a harness that was only built without the settings. The
/// others of the same source are built without them at once.
static SET_ASIDE: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

fn set_aside() -> std::sync::MutexGuard<'static, BTreeSet<PathBuf>> {
    SET_ASIDE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What becomes of `run`, which builds a harness for `candidate` below
/// `work_dir`: without the settings of the editor when it fails with them.
pub(super) fn attempt(
    candidate: &Candidate,
    work_dir: &Path,
    run: impl Fn() -> Result<AttemptResult>,
) -> Result<AttemptResult> {
    let source = &candidate.source_path;
    let is_set_aside = set_aside().contains(source);
    if is_set_aside {
        return without_settings(run);
    }
    let (result, uses_settings) = watching_settings(&run);
    let result = result?;
    let reason = match &result.outcome {
        Outcome::FailedBuild { last_errors, .. } if uses_settings => last_errors.first(),
        _ => return Ok(result),
    };
    let reason = reason.map(build_error_brief).unwrap_or_default();
    let kept = work_dir.join("auto/vscode").join(&candidate.harness_id);
    let result = retry(result, &kept, || without_settings(&run));
    if result.outcome.is_built() && set_aside().insert(source.clone()) {
        let line = format!(
            "{} is built without the settings of VS Code, as a harness does not build with them \
             ({reason})",
            source.display()
        );
        bhfeprintln!("bhf auto: {}", terminal_safe(&line));
    }
    Ok(result)
}

/// The result of `run` when that builds a harness, and else the `failed` one it
/// is tried in place of, whose files, which its report is made of, are at `kept`
/// meanwhile.
fn retry(
    failed: AttemptResult,
    kept: &Path,
    run: impl FnOnce() -> Result<AttemptResult>,
) -> AttemptResult {
    if move_dir(&failed.harness_dir, kept).is_err() {
        return failed;
    }
    match run() {
        Ok(result) if result.outcome.is_built() => {
            let _ = std::fs::remove_dir_all(kept);
            result
        }
        _ => {
            let _ = move_dir(kept, &failed.harness_dir);
            failed
        }
    }
}

/// Put the directory `from` in the place of `to`.
fn move_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    if to.exists() {
        std::fs::remove_dir_all(to)?;
    }
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto::candidate::Lang;

    fn result(dir: &Path, outcome: Outcome) -> AttemptResult {
        let candidate = Candidate {
            harness_id: "h".to_owned(),
            lang: Lang::C,
            source_path: PathBuf::from("a.c"),
            line: 1,
            name: "parse".to_owned(),
            score: 0,
            is_static: false,
            foreign_guard: None,
            input_reachability: None,
            input_reachability_basis: None,
            dialect: None,
        };
        AttemptResult {
            candidate,
            outcome,
            harness_dir: dir.to_path_buf(),
        }
    }

    fn failed_build() -> Outcome {
        Outcome::FailedBuild {
            repairs: Vec::new(),
            retries: 0,
            last_errors: Vec::new(),
        }
    }

    /// The directory of a harness always is that of the result.
    #[test]
    fn the_files_of_the_result_are_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (dir, kept) = (temp.path().join("harnesses/h"), temp.path().join("kept/h"));
        let write = |text: &str| {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("Makefile"), text).unwrap();
        };
        let reason = || "too deep".to_owned();
        for (second, is_kept) in [
            (
                Some(Outcome::Built {
                    repairs: Vec::new(),
                    retries: 0,
                }),
                false,
            ),
            (Some(failed_build()), true),
            (Some(Outcome::UnsupportedParams { reason: reason() }), true),
            (None, true),
        ] {
            write("first");
            let run = || {
                assert!(
                    !dir.exists(),
                    "the second attempt starts in a new directory"
                );
                write("second");
                second
                    .map(|outcome| result(&dir, outcome))
                    .ok_or_else(|| anyhow::anyhow!(reason()))
            };
            let result = retry(result(&dir, failed_build()), &kept, run);
            let is_failed = matches!(result.outcome, Outcome::FailedBuild { .. });
            assert_eq!(is_failed, is_kept);
            let makefile = std::fs::read_to_string(dir.join("Makefile")).unwrap();
            assert_eq!(makefile, if is_kept { "first" } else { "second" });
            assert!(!kept.exists());
        }
    }
}
