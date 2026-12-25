// SPDX-License-Identifier: Apache-2.0

//! The log of the sanitizer replays, a JSON line for each input that was run
//! or skipped (`auto/sanitizer-replay.jsonl`).
//!
//! A run adds to the log that is there. The lines an earlier run wrote about a
//! harness go only once this one has replayed the harness too: until then they
//! are what is known about its corpus.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

/// The log, under the work directory.
pub(crate) const REPLAY_LOG: &str = "auto/sanitizer-replay.jsonl";

pub(crate) struct ReplayLog {
    path: PathBuf,
    /// The length of what earlier runs wrote.
    earlier: u64,
}

impl ReplayLog {
    pub(crate) fn open(work_dir: &Path) -> Self {
        let path = work_dir.join(REPLAY_LOG);
        let earlier = path.metadata().map_or(0, |log| log.len());
        Self { path, earlier }
    }

    /// Append `run` in a single write: several harnesses are replayed at a
    /// time.
    pub(crate) fn append(&self, run: &serde_json::Value) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let log = File::options().create(true).append(true).open(&self.path);
        if let Ok(mut log) = log {
            let _ = log.write_all(format!("{run}\n").as_bytes());
        }
    }

    /// Drop what earlier runs wrote about the harnesses that `is_superseded`
    /// names.
    pub(crate) fn drop_earlier(&self, is_superseded: impl Fn(&str) -> bool) -> io::Result<()> {
        if self.earlier == 0 {
            return Ok(());
        }
        let rewritten = self.path.with_extension("jsonl.tmp");
        let mut kept = BufWriter::new(File::create(&rewritten)?);
        let mut superseded: HashMap<String, bool> = HashMap::new();
        let mut read = 0;
        let mut log = BufReader::new(File::open(&self.path)?);
        let mut line = Vec::new();
        while log.read_until(b'\n', &mut line)? > 0 {
            let is_earlier = read < self.earlier;
            read += line.len() as u64;
            let is_dropped = is_earlier
                && harness_of(&line).is_none_or(|harness_id| {
                    *superseded
                        .entry(harness_id)
                        .or_insert_with_key(|harness_id| is_superseded(harness_id))
                });
            if !is_dropped {
                kept.write_all(&line)?;
            }
            line.clear();
        }
        kept.into_inner()?;
        std::fs::rename(&rewritten, &self.path)
    }
}

/// The harness a line of the log is about.
fn harness_of(line: &[u8]) -> Option<String> {
    let run: serde_json::Value = serde_json::from_slice(line).ok()?;
    run["harness"].as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The harness and input of each line.
    fn lines(work: &Path) -> Vec<String> {
        let log = std::fs::read_to_string(work.join(REPLAY_LOG)).unwrap();
        log.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .map(|run| format!("{} {}", run["harness"], run["input"]).replace('"', ""))
            .collect()
    }

    fn append(log: &ReplayLog, harness_id: &str, input: &str) {
        log.append(&serde_json::json!({ "harness": harness_id, "input": input }));
    }

    #[test]
    fn a_harness_that_is_not_replayed_again_keeps_its_lines() {
        let temp = tempfile::tempdir().unwrap();
        let work = temp.path();
        let first = ReplayLog::open(work);
        append(&first, "H-left", "a");
        append(&first, "H-again", "a");
        append(&first, "H-left", "b");
        first.drop_earlier(|_| true).unwrap();
        assert_eq!(lines(work), ["H-left a", "H-again a", "H-left b"]);

        let second = ReplayLog::open(work);
        append(&second, "H-again", "c");
        second.drop_earlier(|harness| harness == "H-again").unwrap();
        assert_eq!(lines(work), ["H-left a", "H-left b", "H-again c"]);
    }
}
