// SPDX-License-Identifier: Apache-2.0

//! The harness's saved queue (`corpus/<harness>/queue/`): how a pass of the
//! builtin engine starts from it ([`EarlierInputs`]) and how it fills it
//! ([`SavedQueue`]).
//!
//! An input goes in once nothing speaks against it. That is when the run of it
//! in a fresh process has come back clean, for one that was kept from a
//! persistent process, and at once for any other. So a run that is killed
//! leaves what it had found, and one that is told to stop has little left to
//! write.

use super::{crash_input_key, read_seed_file_prefix};
use corpus::manager::CorpusManager;
use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// What a run did with the inputs it found in the saved queue, for its
/// summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct SavedCorpusSummary {
    /// How many there were.
    pub(crate) inputs: usize,
    /// How many the run had the time to run.
    pub(crate) run: usize,
    /// How many of those showed something that the seeds and those before
    /// them did not, and so joined the run's corpus.
    pub(crate) kept: usize,
}

/// An input that an earlier run saved.
pub(super) struct EarlierInput {
    pub(super) bytes: Vec<u8>,
    /// Its file in the queue, unless that has more bytes than this run's
    /// inputs may.
    pub(super) file: Option<PathBuf>,
}

/// What earlier runs saved in the queue, for this one to start from: each
/// input runs again after the seeds, the shortest first, since of two that
/// reach the same the quicker one is to have the credit. Each is read when its
/// turn comes, so that a large queue takes no memory.
///
/// They have the first quarter of a run, and from then on one part in four of
/// it: a saved input shows more than a mutation of one that ran, but a short
/// run is not to spend all of its time on what is known.
pub(super) struct EarlierInputs {
    dir: PathBuf,
    /// The files whose turn is still to come, the next one last.
    left: Vec<OsString>,
    /// The run's budget, and when it began.
    executions: usize,
    time: Option<Duration>,
    began: Instant,
    /// What the ones so far took, and since when the last one runs.
    spent: Duration,
    running: Option<Instant>,
    /// The seeds, and the inputs that ran, by [`crash_input_key`].
    seeds: HashSet<u64>,
    ran: HashSet<u64>,
    summary: SavedCorpusSummary,
}

impl EarlierInputs {
    /// The files in `dir`; none when there is none, and when the run is to
    /// leave them out.
    pub(super) fn in_queue(dir: Option<PathBuf>) -> Self {
        let mut files: Vec<(u64, OsString)> = dir
            .as_deref()
            .and_then(|dir| std::fs::read_dir(dir).ok())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let file = entry.metadata().ok().filter(std::fs::Metadata::is_file)?;
                Some((file.len(), entry.file_name()))
            })
            .collect();
        files.sort_unstable_by(|a, b| b.cmp(a));
        Self {
            summary: SavedCorpusSummary {
                inputs: files.len(),
                run: 0,
                kept: 0,
            },
            left: files.into_iter().map(|(_, name)| name).collect(),
            dir: dir.unwrap_or_default(),
            executions: 0,
            time: None,
            began: Instant::now(),
            spent: Duration::ZERO,
            running: None,
            seeds: HashSet::new(),
            ran: HashSet::new(),
        }
    }

    /// The run begins now, with this budget. Its `seeds` run anyway.
    pub(super) fn begin<'a>(
        &mut self,
        seeds: impl IntoIterator<Item = &'a [u8]>,
        executions: usize,
        time: Option<Duration>,
    ) {
        if !self.left.is_empty() {
            self.seeds = seeds.into_iter().map(crash_input_key).collect();
        }
        self.executions = executions;
        self.time = time;
        self.began = Instant::now();
    }

    /// How many there are.
    pub(super) fn len(&self) -> usize {
        self.summary.inputs
    }

    /// The input to run next, up to `max_len` bytes of it, if it is the turn of
    /// one after `executions` of the run.
    pub(super) fn next_due(&mut self, executions: usize, max_len: usize) -> Option<EarlierInput> {
        if let Some(since) = self.running.take() {
            self.spent += since.elapsed();
        }
        if self.left.is_empty() {
            return None;
        }
        let now = Instant::now();
        let due = has_a_share(
            self.summary.run as u128,
            executions as u128,
            self.executions as u128,
        ) && self.time.is_none_or(|time| {
            has_a_share(
                self.spent.as_nanos(),
                now.duration_since(self.began).as_nanos(),
                time.as_nanos(),
            )
        });
        if !due {
            return None;
        }
        while let Some(name) = self.left.pop() {
            let file = self.dir.join(name);
            // It may be gone: another worker ran it, and it crashed.
            let Ok((bytes, len)) = read_seed_file_prefix(&file, max_len) else {
                continue;
            };
            let key = crash_input_key(&bytes);
            if bytes.is_empty() || self.seeds.contains(&key) || !self.ran.insert(key) {
                continue;
            }
            self.summary.run += 1;
            self.running = Some(now);
            let file = (bytes.len() as u64 == len).then_some(file);
            return Some(EarlierInput { bytes, file });
        }
        None
    }

    /// The last one joined the run's corpus.
    pub(super) fn kept(&mut self) {
        self.summary.kept += 1;
    }

    /// Whether `input` is one of those that ran.
    pub(super) fn has_run(&self, input: &[u8]) -> bool {
        self.ran.contains(&crash_input_key(input))
    }

    pub(super) fn summary(&self) -> Option<SavedCorpusSummary> {
        (self.summary.inputs > 0).then_some(self.summary)
    }
}

/// Whether what took `used` of a run that is `so_far` into its `budget` may
/// have more: the first quarter, and then a quarter of what goes on.
fn has_a_share(used: u128, so_far: u128, budget: u128) -> bool {
    used * 4 <= so_far + budget - budget / 4
}

pub(super) struct SavedQueue {
    corpus: CorpusManager,
    harness_id: String,
    /// The inputs that go in once their fresh run is back, by
    /// [`crash_input_key`].
    awaited: HashSet<u64>,
    /// How many files this pass has written.
    written: usize,
    /// Whether it was said that inputs are missing from it.
    said: bool,
}

impl SavedQueue {
    pub(super) fn new(corpus: CorpusManager, harness_id: &str) -> Self {
        Self {
            corpus,
            harness_id: harness_id.to_owned(),
            awaited: HashSet::new(),
            written: 0,
            said: false,
        }
    }

    /// `input` was kept and sent to be run in a fresh process: it goes in when
    /// that has come back clean.
    pub(super) fn await_check_of(&mut self, input: &[u8]) {
        self.awaited.insert(crash_input_key(input));
    }

    /// The fresh run of `input` came back clean: whether it goes in now.
    pub(super) fn checked(&mut self, input: &[u8]) -> bool {
        self.awaited.remove(&crash_input_key(input))
    }

    /// Put `inputs` in the queue, those that are not there yet.
    pub(super) fn save<B: AsRef<[u8]>>(&mut self, inputs: impl IntoIterator<Item = B>) {
        let left_out = self.corpus.left_out();
        match self
            .corpus
            .persist_coverage_corpus(&self.harness_id, inputs)
        {
            Ok(written) => self.written += written,
            Err(error) => self.say(&format!("could not save the corpus: {error}")),
        }
        if self.corpus.left_out() > left_out {
            self.say(&format!(
                "the saved queue in corpus/{}/queue is full, and inputs found from here on are \
                 not saved in it: `bhf corpus minimize` makes it smaller, \
                 BHF_MAX_CORPUS_ENTRIES and BHF_MAX_CORPUS_BYTES its limits larger",
                self.harness_id
            ));
        }
    }

    /// Take `input` out of the queue, where an earlier pass (or an older bhf)
    /// may have put it before a fresh run showed that it crashes.
    pub(super) fn forget(&self, input: &[u8]) {
        self.corpus.forget(&self.harness_id, input);
    }

    /// Once a pass: every input after the first would say the same.
    fn say(&mut self, what: &str) {
        if !std::mem::replace(&mut self.said, true) {
            bhfeprintln!("bhf fuzz: warning: {what}");
        }
    }

    /// How many inputs this pass has added to the queue.
    pub(super) fn written(&self) -> usize {
        self.written
    }

    /// Record the classified `events` of a run of `input`
    /// ([`CorpusManager::record`]).
    pub(super) fn record(
        &mut self,
        input: &[u8],
        events: &[event_log::Event],
    ) -> Result<Vec<corpus::SignatureRecord>, corpus::CorpusError> {
        self.corpus.record(&self.harness_id, input, events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;
    use std::path::Path;

    /// A queue of files with these names and contents.
    fn queue_of(dir: &Path, files: &[(&str, &[u8])]) -> EarlierInputs {
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        EarlierInputs::in_queue(Some(dir.to_path_buf()))
    }

    /// The inputs that `earlier` has for a run of `executions`, with the
    /// number of the execution each came at.
    fn runs(earlier: &mut EarlierInputs, executions: usize) -> Vec<(usize, Vec<u8>)> {
        earlier.begin([], executions, None);
        (0..executions)
            .filter_map(|at| Some((at, earlier.next_due(at, 100)?.bytes)))
            .collect()
    }

    /// The shortest first; not the empty one, not one that is a seed, and one
    /// that is there twice only once. A file that is gone is passed over, a
    /// directory is none, and an input is cut to the longest the run takes.
    #[test]
    fn earlier_inputs_run_once_each_from_the_shortest_to_the_longest() {
        let dir = TestDir::new("earlier-inputs");
        std::fs::create_dir(dir.join("directory")).unwrap();
        let mut earlier = queue_of(
            &dir,
            &[
                ("a", b"seven b"),
                ("b", b"bb"),
                ("c", b""),
                ("d", b"seed"),
                ("e", b"bb"),
                ("f", b"gone"),
                ("g", b"1"),
            ],
        );
        assert_eq!(earlier.len(), 7);
        std::fs::remove_file(dir.join("f")).unwrap();
        earlier.begin([b"seed".as_slice()], 1000, None);
        let mut ran = Vec::new();
        while let Some(input) = earlier.next_due(ran.len(), 5) {
            assert!(earlier.has_run(&input.bytes));
            ran.push((input.bytes, input.file));
        }
        let expected: [(&[u8], Option<&str>); 3] =
            [(b"1", Some("g")), (b"bb", Some("b")), (b"seven", None)];
        assert_eq!(
            ran,
            expected.map(|(bytes, file)| (bytes.to_vec(), file.map(|file| dir.join(file))))
        );
        assert!(!earlier.has_run(b"seed"));
        earlier.kept();
        assert_eq!(
            earlier.summary(),
            Some(SavedCorpusSummary {
                inputs: 7,
                run: 3,
                kept: 1
            })
        );
    }

    /// The first quarter of a run is theirs, and one execution in four after.
    #[test]
    fn earlier_inputs_leave_a_run_most_of_its_executions() {
        let dir = TestDir::new("earlier-share");
        let names: Vec<String> = (100..400).map(|n| n.to_string()).collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), name.as_bytes()))
            .collect();
        let mut earlier = queue_of(&dir, &files);
        let at: Vec<usize> = runs(&mut earlier, 100)
            .into_iter()
            .map(|run| run.0)
            .collect();
        let first: Vec<usize> = (0..26).collect();
        assert_eq!(at[..26], first, "{at:?}");
        assert_eq!(at.len(), 44, "a quarter, and a quarter of the rest");
        assert!(at[26..].windows(2).all(|pair| pair[1] - pair[0] == 4));

        // When they all fit in, they all come first.
        let mut earlier = queue_of(&dir, &files);
        let at: Vec<usize> = runs(&mut earlier, 1200)
            .into_iter()
            .map(|run| run.0)
            .collect();
        assert_eq!(at, (0..300).collect::<Vec<_>>());
    }

    /// The same shares of a run's time, whatever the number of executions.
    #[test]
    fn earlier_inputs_leave_a_run_most_of_its_time() {
        let dir = TestDir::new("earlier-time");
        let mut earlier = queue_of(&dir, &[("a", b"a"), ("b", b"b"), ("c", b"c"), ("d", b"d")]);
        let budget = Duration::from_secs(400);
        let ago = |time: Duration| Instant::now().checked_sub(time).unwrap();
        earlier.begin([], usize::MAX, Some(budget));
        assert_eq!(earlier.next_due(0, 9).unwrap().bytes, b"a");
        // All the time so far was theirs: a little less than a quarter of the
        // run's, then a little more.
        earlier.running = None;
        earlier.spent = budget / 4 - Duration::from_secs(1);
        earlier.began = ago(earlier.spent);
        assert_eq!(earlier.next_due(1, 9).unwrap().bytes, b"b");
        earlier.running = None;
        earlier.spent = budget / 4 + Duration::from_secs(1);
        earlier.began = ago(earlier.spent);
        assert!(earlier.next_due(2, 9).is_none());
        // Then the run had some for itself.
        earlier.began = ago(earlier.spent + Duration::from_secs(9));
        assert_eq!(earlier.next_due(3, 9).unwrap().bytes, b"c");
        // How long one takes counts until the next is asked for.
        earlier.running = Some(ago(Duration::from_secs(20)));
        assert!(earlier.next_due(4, 9).is_none());
        assert!(earlier.spent >= budget / 4 + Duration::from_secs(21));
    }

    #[test]
    fn a_run_without_a_queue_has_no_earlier_inputs() {
        let dir = TestDir::new("earlier-none");
        for queue in [None, Some(dir.join("missing")), Some(dir.to_path_buf())] {
            let mut earlier = EarlierInputs::in_queue(queue);
            assert_eq!(earlier.len(), 0);
            assert!(runs(&mut earlier, 10).is_empty());
            assert!(earlier.summary().is_none());
        }
    }

    fn saved(work: &Path) -> Vec<Vec<u8>> {
        let mut inputs: Vec<Vec<u8>> = std::fs::read_dir(work.join("corpus/H/queue"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| std::fs::read(entry.path()).unwrap())
            .collect();
        inputs.sort();
        inputs
    }

    fn queue(work: &Path, entries: usize) -> SavedQueue {
        let corpus = CorpusManager::new(work.to_path_buf()).with_retention_limits(entries, 1 << 20);
        SavedQueue::new(corpus, "H")
    }

    /// An input that was kept goes in when its check is back, once, and one
    /// that was only checked (what it showed did not come back) never does.
    #[test]
    fn a_kept_input_goes_in_once_it_was_checked() {
        let dir = TestDir::new("saved-queue");
        let mut queue = queue(&dir, 100);
        queue.await_check_of(b"kept");
        assert!(!queue.checked(b"let go"));
        assert!(queue.checked(b"kept"));
        assert!(!queue.checked(b"kept"));
        queue.save([b"kept"]);
        // What is there already is not counted again.
        queue.save([b"kept".as_slice(), b"another"]);
        assert_eq!(queue.written(), 2);
        assert_eq!(saved(&dir), [b"another".to_vec(), b"kept".to_vec()]);
    }

    /// The limits hold across saves, and that inputs are missing is said once.
    #[test]
    fn a_full_queue_takes_no_more_and_says_so_once() {
        let dir = TestDir::new("saved-queue-full");
        let mut queue = queue(&dir, 2);
        queue.save([b"1", b"2"]);
        assert!(!queue.said);
        queue.save([b"1"]);
        assert!(!queue.said, "it is there");
        queue.save([b"3"]);
        assert!(queue.said);
        assert_eq!(queue.written(), 2);
        assert_eq!(saved(&dir), [b"1", b"2"]);
    }
}
