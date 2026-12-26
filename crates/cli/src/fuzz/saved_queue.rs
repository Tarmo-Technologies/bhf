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
use std::collections::{HashSet, VecDeque};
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

/// An input that an earlier run found.
pub(super) struct EarlierInput {
    pub(super) bytes: Vec<u8>,
    /// Its file in the queue, unless that has more bytes than this run's
    /// inputs may.
    pub(super) file: Option<PathBuf>,
    /// The earlier run had no time to check it in a fresh process. This one did
    /// ([`EarlierInputs::cleared`]), and it is not in the queue yet.
    pub(super) cleared: bool,
}

/// What earlier runs saved in the queue, for this one to start from: each
/// input runs again after the seeds, the shortest first, since of two that
/// reach the same the quicker one is to have the credit. Each is read when its
/// turn comes, so that a large queue takes no memory.
///
/// They have the first quarter of a run, and from then on one part in four of
/// it: a saved input shows more than a mutation of one that ran, but a short
/// run is not to spend all of its time on what is known.
///
/// What an earlier run left unchecked has its turn in between, once a fresh
/// process has cleared it.
pub(super) struct EarlierInputs {
    /// `None` when the run is to leave what earlier ones found out.
    dir: Option<PathBuf>,
    /// The files whose turn is still to come, the next one last.
    left: Vec<OsString>,
    /// Inputs that are in no file of the queue, which come before those.
    cleared: VecDeque<Vec<u8>>,
    /// The run's budget, and when it began.
    executions: usize,
    time: Option<Duration>,
    began: Instant,
    /// The bytes of the longest one in the queue, and what an input of the run
    /// may have.
    longest: usize,
    max_len: usize,
    /// How many ran.
    runs: usize,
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
        let longest = files.first().map_or(0, |(len, _)| *len);
        Self {
            longest: usize::try_from(longest).unwrap_or(usize::MAX),
            summary: SavedCorpusSummary {
                inputs: files.len(),
                run: 0,
                kept: 0,
            },
            left: files.into_iter().map(|(_, name)| name).collect(),
            cleared: VecDeque::new(),
            dir,
            executions: 0,
            time: None,
            began: Instant::now(),
            max_len: usize::MAX,
            runs: 0,
            spent: Duration::ZERO,
            running: None,
            seeds: HashSet::new(),
            ran: HashSet::new(),
        }
    }

    /// The bytes of the longest one in the queue.
    pub(super) fn longest(&self) -> usize {
        self.longest
    }

    /// The run begins now, with this budget, and for inputs of up to `max_len`
    /// bytes. Its `seeds` run anyway.
    pub(super) fn begin<'a>(
        &mut self,
        seeds: impl IntoIterator<Item = &'a [u8]>,
        executions: usize,
        time: Option<Duration>,
        max_len: usize,
    ) {
        self.seeds = seeds.into_iter().map(crash_input_key).collect();
        self.executions = executions;
        self.time = time;
        self.max_len = max_len;
        self.began = Instant::now();
    }

    /// A fresh process cleared `input`, which an earlier run left unchecked:
    /// whether it has a turn in this run, and is saved for what it shows there.
    /// If not, all that is known of it is that it showed something once.
    pub(super) fn cleared(&mut self, input: &[u8]) -> bool {
        let key = crash_input_key(input);
        let has_a_turn = self.dir.is_some()
            && !input.is_empty()
            && input.len() <= self.max_len
            && !self.seeds.contains(&key)
            && !self.ran.contains(&key);
        if has_a_turn {
            self.cleared.push_back(input.to_vec());
        }
        has_a_turn
    }

    /// The run is over: those of the [`Self::cleared`] inputs whose turn has not
    /// come.
    pub(super) fn never_ran(&mut self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.cleared)
    }

    /// How many there are.
    pub(super) fn len(&self) -> usize {
        self.summary.inputs
    }

    /// The input to run next, as much of it as the run takes, if it is the turn
    /// of one after `executions` of the run.
    pub(super) fn next_due(&mut self, executions: usize) -> Option<EarlierInput> {
        if let Some(since) = self.running.take() {
            self.spent += since.elapsed();
        }
        if self.left.is_empty() && self.cleared.is_empty() {
            return None;
        }
        let now = Instant::now();
        let due = has_a_share(
            self.runs as u128,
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
        let next = self.next_cleared().or_else(|| self.next_saved())?;
        self.runs += 1;
        self.running = Some(now);
        Some(next)
    }

    fn next_cleared(&mut self) -> Option<EarlierInput> {
        while let Some(bytes) = self.cleared.pop_front() {
            if self.ran.insert(crash_input_key(&bytes)) {
                return Some(EarlierInput {
                    bytes,
                    file: None,
                    cleared: true,
                });
            }
        }
        None
    }

    fn next_saved(&mut self) -> Option<EarlierInput> {
        let dir = self.dir.as_deref()?;
        while let Some(name) = self.left.pop() {
            let file = dir.join(name);
            // It may be gone: another worker ran it, and it crashed.
            let Ok((bytes, len)) = read_seed_file_prefix(&file, self.max_len) else {
                continue;
            };
            let key = crash_input_key(&bytes);
            if bytes.is_empty() || self.seeds.contains(&key) || !self.ran.insert(key) {
                continue;
            }
            self.summary.run += 1;
            let file = (bytes.len() as u64 == len).then_some(file);
            return Some(EarlierInput {
                bytes,
                file,
                cleared: false,
            });
        }
        None
    }

    /// `input`, one of these, joined the run's corpus.
    pub(super) fn kept(&mut self, input: &EarlierInput) {
        self.summary.kept += usize::from(!input.cleared);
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
        earlier.begin([], executions, None, 100);
        (0..executions)
            .filter_map(|at| Some((at, earlier.next_due(at)?.bytes)))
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
        earlier.begin([b"seed".as_slice()], 1000, None, 5);
        let mut ran = Vec::new();
        while let Some(input) = earlier.next_due(ran.len()) {
            assert!(earlier.has_run(&input.bytes));
            assert!(!input.cleared);
            if input.bytes == b"bb" {
                earlier.kept(&input);
            }
            ran.push((input.bytes, input.file));
        }
        let expected: [(&[u8], Option<&str>); 3] =
            [(b"1", Some("g")), (b"bb", Some("b")), (b"seven", None)];
        assert_eq!(
            ran,
            expected.map(|(bytes, file)| (bytes.to_vec(), file.map(|file| dir.join(file))))
        );
        assert!(!earlier.has_run(b"seed"));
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
        earlier.begin([], usize::MAX, Some(budget), 9);
        assert_eq!(earlier.next_due(0).unwrap().bytes, b"a");
        // All the time so far was theirs: a little less than a quarter of the
        // run's, then a little more.
        earlier.running = None;
        earlier.spent = budget / 4 - Duration::from_secs(1);
        earlier.began = ago(earlier.spent);
        assert_eq!(earlier.next_due(1).unwrap().bytes, b"b");
        earlier.running = None;
        earlier.spent = budget / 4 + Duration::from_secs(1);
        earlier.began = ago(earlier.spent);
        assert!(earlier.next_due(2).is_none());
        // Then the run had some for itself.
        earlier.began = ago(earlier.spent + Duration::from_secs(9));
        assert_eq!(earlier.next_due(3).unwrap().bytes, b"c");
        // How long one takes counts until the next is asked for.
        earlier.running = Some(ago(Duration::from_secs(20)));
        assert!(earlier.next_due(4).is_none());
        assert!(earlier.spent >= budget / 4 + Duration::from_secs(21));
    }

    /// What an earlier run left unchecked comes before the queue's files, within
    /// the same share of the run, and is in no count of the queue's.
    #[test]
    fn cleared_inputs_have_a_turn_too() {
        let dir = TestDir::new("earlier-cleared");
        let mut earlier = queue_of(&dir, &[("a", b"a"), ("b", b"bb")]);
        earlier.begin([b"seed".as_slice()], 1000, None, 4);
        assert_eq!(earlier.next_due(0).unwrap().bytes, b"a");
        for (input, has_a_turn) in [
            (b"new".as_slice(), true),
            // It runs as a seed, ran, is longer than the run's inputs, or runs
            // in a process of its own anyway.
            (b"seed", false),
            (b"a", false),
            (b"longer", false),
            (b"", false),
            (b"bb", true),
        ] {
            assert_eq!(earlier.cleared(input), has_a_turn, "{input:?}");
        }
        let next = earlier.next_due(1).unwrap();
        assert_eq!(
            (next.bytes.as_slice(), next.cleared),
            (b"new".as_slice(), true)
        );
        assert_eq!(next.file, None);
        earlier.kept(&next);
        // Not the file of the same bytes after it.
        assert_eq!(earlier.next_due(2).unwrap().bytes, b"bb");
        assert!(earlier.next_due(3).is_none());
        assert_eq!(
            earlier.summary(),
            Some(SavedCorpusSummary {
                inputs: 2,
                run: 1,
                kept: 0
            })
        );

        // They have no larger part of the run than the queue has.
        let mut earlier = queue_of(&dir, &[]);
        earlier.begin([], 40, None, 4);
        for n in 100..140u32 {
            assert!(earlier.cleared(n.to_string().as_bytes()));
        }
        let ran = (0..40).filter(|at| earlier.next_due(*at).is_some()).count();
        assert!((10..20).contains(&ran), "{ran}");
        assert_eq!(earlier.never_ran().len(), 40 - ran);
        assert!(earlier.never_ran().is_empty());

        // A run that starts from its seeds alone leaves them out as well.
        let mut earlier = EarlierInputs::in_queue(None);
        earlier.begin([], 40, None, 4);
        assert!(!earlier.cleared(b"new"));
        assert!(earlier.next_due(0).is_none());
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
