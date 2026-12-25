// SPDX-License-Identifier: Apache-2.0

//! The harness's saved queue (`corpus/<harness>/queue/`) as a pass of the
//! builtin engine fills it: with each input once nothing speaks against it.
//! That is when the run of it in a fresh process has come back clean, for one
//! that was kept from a persistent process, and at once for any other. So a
//! run that is killed leaves what it had found, and one that is told to stop
//! has little left to write.

use super::crash_input_key;
use corpus::manager::CorpusManager;
use std::collections::HashSet;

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
