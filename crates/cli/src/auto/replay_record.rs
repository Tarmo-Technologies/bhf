// SPDX-License-Identifier: Apache-2.0

//! When a target's corpus was last replayed, and what was replayed then
//! (`replays.json` in the harness's directory).
//!
//! A run that is stopped or out of time leaves corpora out. The next one over
//! the same harnesses (`--resume`) takes those first, so that every corpus has
//! its turn, however few of them one run has time for.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auto::layout;
use crate::auto::replays::Target;

const FILE: &str = "replays.json";

#[derive(Serialize, Deserialize)]
struct Record {
    /// The [`digest`] of what was replayed.
    replayed: String,
    /// When (RFC 3339, UTC).
    at: String,
}

/// The last replay of a target, in the order in which targets have their turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Last {
    /// There was none.
    Never,
    /// It was of another corpus or build, or measured something else.
    Other(Timestamp),
    /// It was of the corpus and the build that are there.
    Same(Timestamp),
}

/// The last replay of `target`, seen from a run that measures `what`.
pub(crate) fn last(target: &Target, what: &[&str]) -> Last {
    let Some((replayed, at)) = read(target) else {
        return Last::Never;
    };
    if replayed == digest(target, what) {
        Last::Same(at)
    } else {
        Last::Other(at)
    }
}

fn read(target: &Target) -> Option<(String, Timestamp)> {
    let record = std::fs::read(target.dir.join(FILE)).ok()?;
    let record: Record = serde_json::from_slice(&record).ok()?;
    Some((record.replayed, record.at.parse().ok()?))
}

/// Record that `target` was replayed just now, for what `what` names.
pub(crate) fn record(target: &Target, what: &[&str]) {
    let record = Record {
        replayed: digest(target, what),
        at: super::bug_report::now_rfc3339(),
    };
    if let Ok(bytes) = serde_json::to_vec(&record) {
        let _ = crate::auto::report::atomic_write(&target.dir.join(FILE), &bytes);
    }
}

/// What the result of a replay depends on: what it measures, the build that was
/// fuzzed, and the queue, whose files are named after their content.
fn digest(target: &Target, what: &[&str]) -> String {
    let mut digest = Sha256::new().chain_update(what.join(", "));
    if let Ok(main) = layout::harness_exe(&target.dir, "main").metadata() {
        digest.update(format!("\0{} {:?}", main.len(), main.modified().ok()));
    }
    for input in target.inputs() {
        let name = input.file_name().unwrap_or_default();
        let length = input.metadata().map_or(0, |input| input.len());
        digest.update([0]);
        digest.update(name.as_encoded_bytes());
        digest.update(format!(" {length}"));
    }
    let digest = digest.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replay_is_of_one_corpus_and_build_and_for_what_it_measured() {
        let temp = tempfile::tempdir().unwrap();
        let target = Target::new(temp.path(), "H-1");
        let queue = temp.path().join("corpus/H-1/queue");
        std::fs::create_dir_all(&target.dir).unwrap();
        std::fs::create_dir_all(&queue).unwrap();
        std::fs::write(target.dir.join("main"), "build").unwrap();
        std::fs::write(queue.join("a"), "a").unwrap();
        assert_eq!(last(&target, &["races"]), Last::Never);

        let is_same = |what: &[&str]| matches!(last(&target, what), Last::Same(_));
        record(&target, &["races"]);
        assert!(is_same(&["races"]));
        assert!(!is_same(&["races", "coverage"]));
        std::fs::write(queue.join("b"), "b").unwrap();
        assert!(!is_same(&["races"]));

        record(&target, &["races"]);
        assert!(is_same(&["races"]));
        std::fs::write(target.dir.join("main"), "another build").unwrap();
        assert!(!is_same(&["races"]));
    }
}
