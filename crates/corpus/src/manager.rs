// SPDX-License-Identifier: Apache-2.0

use crate::{classify, compute_signature, resolve_handler, Classification, Signature};
use event_log::{EndEvent, Event, HandlerEvent, MockEvent, RaiseEvent, Testcase, TopLevelEvent};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The directory beside a harness's corpus queue (`corpus/<harness>/`) that
/// holds inputs a fuzz pass kept for their coverage but could not re-run in a
/// fresh process before it ended. They are not queue entries: the next pass
/// re-runs them first and queues only those that come back clean.
pub const UNCHECKED_DIR: &str = "unchecked";

/// `corpus/<harness>/unchecked/` under `work_dir` (see [`UNCHECKED_DIR`]).
pub fn unchecked_dir(work_dir: &Path, harness_id: &str) -> PathBuf {
    work_dir.join("corpus").join(harness_id).join(UNCHECKED_DIR)
}

pub struct CorpusManager {
    root: PathBuf,
    retention: Option<RetentionLimits>,
    usage: HashMap<String, RetentionUsage>,
    /// The signatures [`Self::record`] has met, by harness: on disk already,
    /// or new and recorded (written, or left out by the retention limits).
    /// A harness that raises on most inputs shows the same few signatures on
    /// every execution, and each is then a duplicate by this set alone,
    /// without its hex, its path or a look at the file system.
    known_signatures: HashMap<String, HashSet<Signature>>,
    /// The harnesses whose corpus directories [`Self::record`] has made: it
    /// is called for every execution, and making them again each time cost
    /// six system calls an execution.
    record_dirs_made: HashSet<String>,
    /// How many inputs [`Self::persist_coverage_corpus`] had no room for.
    left_out: usize,
    /// See [`Self::with_shared_queue`].
    shared_queue: Option<PathBuf>,
}

#[derive(Clone, Copy)]
struct RetentionLimits {
    entries: usize,
    bytes: u64,
}

#[derive(Clone, Copy, Default)]
struct RetentionUsage {
    queue_entries: usize,
    bytes: u64,
}

/// Whether `path` holds `bytes`, after which it is named. A file that was cut short,
/// when the disk was full or bhf was killed, does not.
pub fn is_whole(path: &Path, bytes: &[u8]) -> bool {
    fs::metadata(path).is_ok_and(|file| file.is_file() && file.len() == bytes.len() as u64)
}

/// Write `bytes` to `path` so that it is there whole or not at all. Until then they
/// are in a file beside its directory, which nothing takes for an input.
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static WRITTEN: AtomicU64 = AtomicU64::new(0);
    let nth = WRITTEN.fetch_add(1, Ordering::Relaxed);
    let beside = path.parent().and_then(Path::parent);
    let part = beside
        .unwrap_or(Path::new("."))
        .join(format!(".part-{}-{nth}", std::process::id()));
    let written = fs::write(&part, bytes).and_then(|()| fs::rename(&part, path));
    if written.is_err() {
        let _ = fs::remove_file(&part);
    }
    written
}

impl CorpusManager {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            retention: None,
            usage: HashMap::new(),
            known_signatures: HashMap::new(),
            record_dirs_made: HashSet::new(),
            left_out: 0,
            shared_queue: None,
        }
    }

    /// `queue` is the `corpus/<harness>/queue/` that this corpus is merged
    /// into, a campaign's when this is one of its workers': an input that is
    /// there is not written a second time, and what the campaign holds counts
    /// against the retention limits, so that its workers together do not
    /// outgrow them by more than each finds.
    pub fn with_shared_queue(mut self, queue: PathBuf) -> Self {
        self.shared_queue = Some(queue);
        self
    }

    /// How many inputs [`Self::persist_coverage_corpus`] has not written since
    /// the retention limits were reached.
    pub fn left_out(&self) -> usize {
        self.left_out
    }

    /// Bound all files retained under one harness's corpus directory. Event
    /// signatures are covered as well as the end-of-run coverage queue; without
    /// this, `record()` could bypass the fuzzer pool's byte cap and grow the work
    /// directory indefinitely.
    pub fn with_retention_limits(mut self, entries: usize, bytes: usize) -> Self {
        self.retention = Some(RetentionLimits {
            entries,
            bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
        });
        self
    }

    pub fn record(
        &mut self,
        harness_id: &str,
        input: &[u8],
        events: &[Event],
    ) -> Result<Vec<SignatureRecord>, CorpusError> {
        // The harness's directories are there from its first execution on,
        // whether or not it logs an event. An execution that logged none
        // (every one of a harness without the event runtime) has nothing
        // more to do.
        let first_record = !self.record_dirs_made.contains(harness_id);
        if events.is_empty() && !first_record {
            return Ok(Vec::new());
        }
        let harness_root = self.root.join("corpus").join(harness_id);
        let sigs_dir = harness_root.join("sigs");
        let queue_dir = harness_root.join("queue");
        let swallowed_dir = harness_root.join("swallowed");
        let make_dirs = || -> std::io::Result<()> {
            fs::create_dir_all(&sigs_dir)?;
            fs::create_dir_all(&queue_dir)?;
            fs::create_dir_all(&swallowed_dir)
        };
        if first_record {
            make_dirs()?;
            self.record_dirs_made.insert(harness_id.to_owned());
        }

        let mut records = Vec::new();
        for testcase in group_events(events) {
            for (handler_index, classification) in classify(&testcase) {
                let Some(handler) = resolve_handler(&testcase, handler_index) else {
                    continue;
                };
                let signature = compute_signature(&testcase, handler.as_ref());
                if self
                    .known_signatures
                    .get(harness_id)
                    .is_some_and(|known| known.contains(&signature))
                {
                    records.push(SignatureRecord {
                        signature,
                        class: SignatureClass::Duplicate,
                        classification,
                    });
                    continue;
                }
                self.known_signatures
                    .entry(harness_id.to_owned())
                    .or_default()
                    .insert(signature);
                let sig_hex = signature.hex();
                let sig_path = sigs_dir.join(&sig_hex);
                let class = if sig_path.exists() {
                    SignatureClass::Duplicate
                } else {
                    let swallowed = is_swallowed(classification);
                    let lengths = if swallowed {
                        vec![sig_hex.len(), input.len(), input.len()]
                    } else {
                        vec![sig_hex.len(), input.len()]
                    };
                    if self.reserve(harness_id, 1, &lengths)? {
                        // A new signature is rare: make sure of the
                        // directories, which may have been removed since.
                        make_dirs()?;
                        fs::write(&sig_path, &sig_hex)?;
                        fs::write(queue_dir.join(format!("{sig_hex}.bin")), input)?;
                        if swallowed {
                            fs::write(swallowed_dir.join(format!("{sig_hex}.bin")), input)?;
                        }
                    }
                    SignatureClass::New
                };

                records.push(SignatureRecord {
                    signature,
                    class,
                    classification,
                });
            }
        }

        Ok(records)
    }

    /// Persist the engine's coverage-guided corpus (#401): write each input to
    /// `corpus/<hid>/queue/<sha256>.bin`, content-hash-named and deduplicated by
    /// hash. Returns the number of NEW files written.
    ///
    /// Unlike [`record`](Self::record), this does not require a classified event:
    /// a plain coverage-increasing input (the #398 pool) IS the corpus, and was
    /// previously held only in memory and lost on exit, leaving `queue/` empty
    /// after a clean run. Seeds passed here are included so the on-disk corpus
    /// fully explains the run's reported coverage and is replayable through a
    /// neutral coverage build / `corpus minimize`.
    pub fn persist_coverage_corpus<I, B>(
        &mut self,
        harness_id: &str,
        inputs: I,
    ) -> Result<usize, CorpusError>
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let queue_dir = self.root.join("corpus").join(harness_id).join("queue");
        fs::create_dir_all(&queue_dir)?;
        let mut written = 0usize;
        for input in inputs {
            let bytes = input.as_ref();
            if bytes.is_empty() {
                continue;
            }
            let name = format!("{}.bin", content_hex(&Sha256::digest(bytes)));
            let path = queue_dir.join(&name);
            let shared = self.shared_queue.as_ref();
            if is_whole(&path, bytes)
                || shared.is_some_and(|queue| is_whole(&queue.join(&name), bytes))
            {
                continue;
            }
            if !self.reserve(harness_id, 1, &[bytes.len()])? {
                self.left_out += 1;
                continue;
            }
            write_whole(&path, bytes)?;
            written += 1;
        }
        Ok(written)
    }

    /// Take `input` out of the harness's queue, and out of the one that is
    /// merged into ([`Self::with_shared_queue`]), if it is in there under the
    /// name [`Self::persist_coverage_corpus`] gives it.
    pub fn forget(&self, harness_id: &str, input: &[u8]) {
        let name = format!("{}.bin", content_hex(&Sha256::digest(input)));
        let own = self.root.join("corpus").join(harness_id).join("queue");
        for queue in [Some(&own), self.shared_queue.as_ref()]
            .into_iter()
            .flatten()
        {
            let _ = fs::remove_file(queue.join(&name));
        }
    }

    fn reserve(
        &mut self,
        harness_id: &str,
        queue_entries: usize,
        file_lengths: &[usize],
    ) -> Result<bool, CorpusError> {
        let Some(limits) = self.retention else {
            return Ok(true);
        };
        if !self.usage.contains_key(harness_id) {
            let root = self.root.join("corpus").join(harness_id);
            let mut usage = retention_usage(&root)?;
            if let Some(campaign) = self.shared_queue.as_deref().and_then(Path::parent) {
                let held = retention_usage(campaign)?;
                usage.queue_entries += held.queue_entries;
                usage.bytes = usage.bytes.saturating_add(held.bytes);
            }
            self.usage.insert(harness_id.to_owned(), usage);
        }
        let usage = self.usage.get_mut(harness_id).expect("inserted above");
        let added_bytes = file_lengths.iter().fold(0_u64, |total, length| {
            total.saturating_add(estimated_allocated_bytes(*length))
        });
        if usage.queue_entries.saturating_add(queue_entries) > limits.entries
            || usage.bytes.saturating_add(added_bytes) > limits.bytes
        {
            return Ok(false);
        }
        usage.queue_entries = usage.queue_entries.saturating_add(queue_entries);
        usage.bytes = usage.bytes.saturating_add(added_bytes);
        Ok(true)
    }
}

fn retention_usage(root: &Path) -> Result<RetentionUsage, CorpusError> {
    let mut usage = RetentionUsage::default();
    if !root.exists() {
        return Ok(usage);
    }
    let queue = root.join("queue");
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        usage.bytes = usage
            .bytes
            .saturating_add(metadata_allocated_bytes(&metadata));
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                let child = entry.path();
                if path == queue && child.is_file() {
                    usage.queue_entries = usage.queue_entries.saturating_add(1);
                }
                pending.push(child);
            }
        }
    }
    Ok(usage)
}

#[cfg(unix)]
fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.blocks().saturating_mul(512)
}

/// Windows gives a file's length only. What a pass counted for an input it saved
/// is what the next pass has to count for it, or the queue outgrows its limit.
#[cfg(not(unix))]
fn metadata_allocated_bytes(metadata: &fs::Metadata) -> u64 {
    estimated_allocated_bytes(usize::try_from(metadata.len()).unwrap_or(usize::MAX))
}

/// Conservative pre-write allocation estimate for the common 4 KiB filesystem
/// block. The campaign-wide work-dir guard measures actual blocks afterward.
fn estimated_allocated_bytes(length: usize) -> u64 {
    const BLOCK: u64 = 4096;
    let length = u64::try_from(length).unwrap_or(u64::MAX);
    length.max(1).saturating_add(BLOCK - 1) / BLOCK * BLOCK
}

/// Lowercase-hex of a digest, for content-hash corpus filenames.
fn content_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureRecord {
    pub signature: Signature,
    pub class: SignatureClass,
    pub classification: Classification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureClass {
    New,
    Duplicate,
}

#[derive(Debug, thiserror::Error)]
pub enum CorpusError {
    #[error("I/O error while updating corpus")]
    Io(#[from] std::io::Error),
    #[error("JSON error while updating corpus")]
    Json(#[from] serde_json::Error),
    #[error("handler index {index} is not present in testcase")]
    InvalidHandlerIndex { index: usize },
}

fn is_swallowed(classification: Classification) -> bool {
    matches!(
        classification,
        Classification::SwallowedPredefined | Classification::SwallowedUser
    )
}

fn group_events(events: &[Event]) -> Vec<Testcase> {
    let mut testcases = Vec::new();
    let mut current: Option<Testcase> = None;

    for (sequence_index, event) in events.iter().enumerate() {
        match event {
            Event::Begin { testcase_id } => {
                if let Some(open) = current.replace(Testcase {
                    testcase_id: *testcase_id,
                    target_id: 0,
                    target_entered: false,
                    crumbs: Vec::new(),
                    handlers: Vec::new(),
                    raises: Vec::new(),
                    top_level: None,
                    end: None,
                    mocks: Vec::new(),
                }) {
                    testcases.push(open);
                }
            }
            Event::End { result_class } => {
                if let Some(mut testcase) = current.take() {
                    testcase.end = Some(EndEvent {
                        result_class: *result_class,
                    });
                    testcases.push(testcase);
                }
            }
            Event::Crumb { id } => {
                if let Some(testcase) = &mut current {
                    testcase.crumbs.push(*id);
                }
            }
            Event::Target { id } => {
                if let Some(testcase) = &mut current {
                    testcase.target_id = *id;
                }
            }
            Event::TargetEntry => {
                if let Some(testcase) = &mut current {
                    testcase.target_entered = true;
                }
            }
            Event::Handler {
                exception_name,
                exception_message,
                handler_file,
                handler_line,
                last_breadcrumb,
                target_id,
                testcase_id,
            } => {
                if let Some(testcase) = &mut current {
                    testcase.handlers.push(HandlerEvent {
                        sequence_index,
                        exception_name: exception_name.clone(),
                        exception_message: exception_message.clone(),
                        handler_file: handler_file.clone(),
                        handler_line: *handler_line,
                        last_breadcrumb: *last_breadcrumb,
                        target_id: *target_id,
                        testcase_id: *testcase_id,
                    });
                }
            }
            Event::Raise {
                exception_name,
                file,
                line,
                breadcrumb,
            } => {
                if let Some(testcase) = &mut current {
                    testcase.raises.push(RaiseEvent {
                        sequence_index,
                        exception_name: exception_name.clone(),
                        file: file.clone(),
                        line: *line,
                        breadcrumb: *breadcrumb,
                    });
                }
            }
            Event::Mock { symbol } => {
                if let Some(testcase) = &mut current {
                    testcase.mocks.push(MockEvent {
                        symbol: symbol.clone(),
                    });
                }
            }
            Event::TopLevel {
                exception_name,
                exception_message,
            } => {
                if let Some(testcase) = &mut current {
                    testcase.top_level = Some(TopLevelEvent {
                        exception_name: exception_name.clone(),
                        exception_message: exception_message.clone(),
                    });
                }
            }
        }
    }

    if let Some(testcase) = current {
        testcases.push(testcase);
    }

    testcases
}

#[cfg(test)]
mod tests {
    use super::{is_whole, write_whole, CorpusManager, SignatureClass};
    use event_log::Event;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn record_new_signature_returns_new_class() {
        let (_root_guard, root) = temp_dir("new-class");
        let mut manager = CorpusManager::new(root);

        let records = manager
            .record("harness", b"input", &swallowed_events(1))
            .unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].class, SignatureClass::New);
    }

    #[test]
    fn record_duplicate_signature_returns_duplicate_class() {
        let (_root_guard, root) = temp_dir("duplicate-class");
        let mut manager = CorpusManager::new(root);
        let events = swallowed_events(1);

        manager.record("harness", b"input", &events).unwrap();
        let records = manager.record("harness", b"input", &events).unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].class, SignatureClass::Duplicate);
    }

    /// A signature is met in three ways: on disk from an earlier run, new to
    /// this manager, or one this manager has met already. The last is told
    /// from memory alone, per harness, and the first two by the file.
    #[test]
    fn record_knows_a_signature_by_harness_from_disk_or_from_memory() {
        let (_root_guard, root) = temp_dir("known-signatures");
        let events = swallowed_events(1);
        let first = CorpusManager::new(root.clone())
            .record("harness", b"input", &events)
            .unwrap();
        assert_eq!(first[0].class, SignatureClass::New);

        // Another manager over the same work directory (a later pass): the
        // signature is on disk.
        let mut later = CorpusManager::new(root.clone());
        let on_disk = later.record("harness", b"other", &events).unwrap();
        assert_eq!(on_disk[0].class, SignatureClass::Duplicate);
        // Met once, it stays a duplicate without its file.
        fs::remove_dir_all(root.join("corpus/harness/sigs")).unwrap();
        let from_memory = later.record("harness", b"other", &events).unwrap();
        assert_eq!(from_memory[0].class, SignatureClass::Duplicate);
        assert!(!root.join("corpus/harness/sigs").exists());
        // Another harness's signatures are its own.
        let other_harness = later.record("harness-b", b"input", &events).unwrap();
        assert_eq!(other_harness[0].class, SignatureClass::New);
        assert_eq!(other_harness[0].signature, first[0].signature);
    }

    #[test]
    fn record_writes_input_to_queue_directory() {
        let (_root_guard, root) = temp_dir("queue");
        let mut manager = CorpusManager::new(root.clone());

        let records = manager
            .record("harness", b"input-bytes", &swallowed_events(1))
            .unwrap();
        let queue_path = root
            .join("corpus/harness/queue")
            .join(format!("{}.bin", records[0].signature.hex()));

        assert_eq!(fs::read(queue_path).unwrap(), b"input-bytes");
    }

    #[test]
    fn record_swallowed_classification_also_writes_swallowed_directory() {
        let (_root_guard, root) = temp_dir("swallowed");
        let mut manager = CorpusManager::new(root.clone());

        let records = manager
            .record("harness", b"input", &swallowed_events(1))
            .unwrap();
        let swallowed_path = root
            .join("corpus/harness/swallowed")
            .join(format!("{}.bin", records[0].signature.hex()));

        assert_eq!(fs::read(swallowed_path).unwrap(), b"input");
    }

    #[test]
    fn record_explicit_raise_classification_does_not_write_swallowed() {
        let (_root_guard, root) = temp_dir("explicit");
        let mut manager = CorpusManager::new(root.clone());

        let records = manager
            .record("harness", b"input", &explicit_raise_events())
            .unwrap();
        let swallowed_path = root
            .join("corpus/harness/swallowed")
            .join(format!("{}.bin", records[0].signature.hex()));

        assert!(!swallowed_path.exists());
    }

    #[test]
    fn record_creates_directory_tree_if_missing() {
        let (_root_guard, root) = temp_dir("dirs");
        let mut manager = CorpusManager::new(root.clone());

        manager
            .record("harness", b"input", &swallowed_events(1))
            .unwrap();

        assert!(root.join("corpus/harness/sigs").is_dir());
        assert!(root.join("corpus/harness/queue").is_dir());
        assert!(root.join("corpus/harness/swallowed").is_dir());
    }

    #[test]
    fn a_queue_file_that_was_cut_short_is_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = CorpusManager::new(dir.path().to_path_buf());
        let queue = dir.path().join("corpus/harness/queue");
        assert_eq!(
            manager
                .persist_coverage_corpus("harness", [b"input"])
                .unwrap(),
            1
        );
        let file = fs::read_dir(&queue).unwrap().next().unwrap().unwrap();
        // The disk was full, or bhf was killed.
        for left in [&b""[..], b"in"] {
            fs::write(file.path(), left).unwrap();
            assert!(!is_whole(&file.path(), b"input"));
            assert_eq!(
                manager
                    .persist_coverage_corpus("harness", [b"input"])
                    .unwrap(),
                1
            );
            assert_eq!(fs::read(file.path()).unwrap(), b"input");
        }
        assert_eq!(
            manager
                .persist_coverage_corpus("harness", [b"input"])
                .unwrap(),
            0
        );
        let count = |dir: &Path| fs::read_dir(dir).unwrap().count();
        assert_eq!((count(&queue), count(queue.parent().unwrap())), (1, 1));
        // A write that fails leaves nothing.
        assert!(write_whole(&queue.join("none/file"), b"input").is_err());
        assert!(write_whole(&queue, b"input").is_err());
        assert_eq!((count(&queue), count(queue.parent().unwrap())), (1, 1));
        assert_eq!(count(&dir.path().join("corpus")), 1);
    }

    #[test]
    fn persist_coverage_corpus_writes_content_hashed_dedups_and_skips_empty() {
        let (_root_guard, root) = temp_dir("persist");
        let mut manager = CorpusManager::new(root.clone());

        // Two distinct inputs + a duplicate of the first + an empty input.
        let written = manager
            .persist_coverage_corpus(
                "harness",
                vec![
                    b"alpha".to_vec(),
                    b"beta".to_vec(),
                    b"alpha".to_vec(),
                    Vec::new(),
                ],
            )
            .unwrap();
        assert_eq!(written, 2, "duplicate and empty inputs must not add files");

        let queue = root.join("corpus/harness/queue");
        let files: Vec<_> = fs::read_dir(&queue)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 2, "two unique inputs -> two files");
        // Content-hash-named (.bin), and the bytes round-trip.
        let contents: Vec<Vec<u8>> = files.iter().map(|p| fs::read(p).unwrap()).collect();
        assert!(contents.iter().any(|c| c == b"alpha"));
        assert!(contents.iter().any(|c| c == b"beta"));
        for p in &files {
            let name = p.file_name().unwrap().to_str().unwrap();
            assert!(name.ends_with(".bin"));
            assert!(name
                .trim_end_matches(".bin")
                .chars()
                .all(|c| c.is_ascii_hexdigit()));
        }

        // A second call with an already-persisted input writes nothing new.
        let again = manager
            .persist_coverage_corpus("harness", vec![b"alpha".to_vec()])
            .unwrap();
        assert_eq!(again, 0, "re-persisting an existing input is a no-op");
    }

    #[test]
    fn retention_limit_bounds_event_and_coverage_queue_together() {
        let (_root_guard, root) = temp_dir("bounded");
        let mut manager = CorpusManager::new(root.clone()).with_retention_limits(1, 1024 * 1024);

        let first = manager
            .record("harness", b"event-input", &swallowed_events(1))
            .unwrap();
        let second = manager
            .record("harness", b"second-event", &swallowed_events(2))
            .unwrap();
        assert_eq!(first[0].class, SignatureClass::New);
        assert_eq!(second[0].class, SignatureClass::New);

        let coverage_written = manager
            .persist_coverage_corpus("harness", vec![b"coverage-input".to_vec()])
            .unwrap();
        assert_eq!(coverage_written, 0, "the shared queue entry cap is full");
        assert_eq!(manager.left_out(), 1);
        let queue = root.join("corpus/harness/queue");
        assert_eq!(fs::read_dir(queue).unwrap().count(), 1);

        // A signature dropped only because retention was full is still deduped in
        // memory; repeated events must not masquerade as fresh corpus progress.
        let duplicate = manager
            .record("harness", b"second-event", &swallowed_events(2))
            .unwrap();
        assert_eq!(duplicate[0].class, SignatureClass::Duplicate);
    }

    /// A worker of a campaign saves what the campaign's queue has not, and
    /// what is in that counts against its limits.
    #[test]
    fn a_worker_adds_to_its_campaigns_queue_and_shares_its_limits() {
        let (_root_guard, root) = temp_dir("shared-queue");
        let large = vec![b'2'; 60 * 1024];
        CorpusManager::new(root.clone())
            .persist_coverage_corpus("harness", [b"one".as_slice(), &large])
            .unwrap();
        let shared = root.join("corpus/harness/queue");
        let worker = |entries: usize, bytes: usize| {
            let (guard, tree) = temp_dir("shared-queue-worker");
            let manager = CorpusManager::new(tree.clone())
                .with_retention_limits(entries, bytes)
                .with_shared_queue(shared.clone());
            (guard, tree.join("corpus/harness/queue"), manager)
        };

        let (_guard, queue, mut manager) = worker(3, 1 << 20);
        let written = manager
            .persist_coverage_corpus("harness", [b"one".as_slice(), b"three", b"four"])
            .unwrap();
        assert_eq!((written, manager.left_out()), (1, 1), "room for one more");
        let files: Vec<_> = fs::read_dir(&queue).unwrap().flatten().collect();
        assert_eq!(files.len(), 1);
        assert_eq!(fs::read(files[0].path()).unwrap(), b"three");
        assert_eq!(fs::read_dir(&shared).unwrap().count(), 2, "left as it was");

        // An input that turns out to crash is in neither afterwards.
        manager.forget("harness", b"one");
        manager.forget("harness", b"three");
        manager.forget("harness", b"four");
        assert_eq!(fs::read_dir(&queue).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&shared).unwrap().count(), 1);

        // What the campaign holds takes nearly all of these.
        let (_guard, _, mut manager) = worker(100, 64 * 1024);
        let written = manager
            .persist_coverage_corpus("harness", [b"three"])
            .unwrap();
        assert_eq!((written, manager.left_out()), (0, 1));
    }

    #[test]
    fn record_includes_unhandled_top_level_escape_as_new_signature() {
        let (_root_guard, root) = temp_dir("unhandled");
        let mut manager = CorpusManager::new(root.clone());

        let records = manager
            .record("harness", b"input", &unhandled_events())
            .unwrap();

        // The escaped (uncaught) exception must be recorded as a distinct
        // corpus signature so the fuzz gate can surface it as a real finding.
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].class, SignatureClass::New);
        assert_eq!(records[0].classification, crate::Classification::Unhandled);
        // It is not a swallowed exception, so no swallowed/ entry.
        let swallowed_path = root
            .join("corpus/harness/swallowed")
            .join(format!("{}.bin", records[0].signature.hex()));
        assert!(!swallowed_path.exists());
    }

    fn unhandled_events() -> Vec<Event> {
        vec![
            Event::Begin { testcase_id: 1 },
            Event::Target { id: 0x42 },
            Event::Crumb { id: 7 },
            Event::TopLevel {
                exception_name: "PROGRAM_ERROR".to_owned(),
                exception_message: "escaped to harness".to_owned(),
            },
            Event::End { result_class: 1 },
        ]
    }

    fn swallowed_events(last_breadcrumb: u32) -> Vec<Event> {
        vec![
            Event::Begin { testcase_id: 1 },
            Event::Target { id: 0x42 },
            Event::Crumb {
                id: last_breadcrumb,
            },
            Event::Handler {
                exception_name: "CONSTRAINT_ERROR".to_owned(),
                exception_message: "bad input".to_owned(),
                handler_file: "pkg.adb".to_owned(),
                handler_line: 9,
                last_breadcrumb,
                target_id: 0x42,
                testcase_id: 1,
            },
            Event::End { result_class: 0 },
        ]
    }

    fn explicit_raise_events() -> Vec<Event> {
        vec![
            Event::Begin { testcase_id: 1 },
            Event::Target { id: 0x42 },
            Event::Raise {
                exception_name: "CONSTRAINT_ERROR".to_owned(),
                file: "pkg.adb".to_owned(),
                line: 8,
                breadcrumb: 1,
            },
            Event::Handler {
                exception_name: "CONSTRAINT_ERROR".to_owned(),
                exception_message: "bad input".to_owned(),
                handler_file: "pkg.adb".to_owned(),
                handler_line: 9,
                last_breadcrumb: 1,
                target_id: 0x42,
                testcase_id: 1,
            },
            Event::End { result_class: 0 },
        ]
    }

    fn temp_dir(name: &str) -> (tempfile::TempDir, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp
            .path()
            .join(format!("bhf-corpus-manager-{name}-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        (dir_tmp, dir)
    }
}
