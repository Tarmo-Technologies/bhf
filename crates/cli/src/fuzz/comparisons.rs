// SPDX-License-Identifier: Apache-2.0

//! The built-in engine's comparison guidance (RedQueen's input-to-state
//! replacement, #400): the shared ring a harness records one run's comparisons
//! in, and what is left to try of the replacements they suggest for each entry
//! of the pool.

use cmplog::Splices;
#[cfg(any(unix, windows))]
use std::path::PathBuf;

/// The bytes of the driver's comparison ring (`BHF_CMP_BYTES` in
/// `c_runtime/bhf_driver.c`), which starts with `[u32 armed][u32 used]`.
///
/// What follows is told by `used`. With [`BHF_CMP_RECORDS`] set it is the
/// bytes of the records behind the header ([`cmplog::ring::records`]).
/// Without, it is the count of the fixed-size records
/// ([`cmplog::ring::fixed_records`]) an older driver, the copies of it in the
/// harness templates and the Java agent write, [`BHF_CMP_CAP`] at most.
#[cfg(any(unix, windows))]
pub(super) const BHF_CMP_BYTES: usize = 1 << 18;
#[cfg(any(unix, windows))]
const BHF_CMP_HEADER: usize = 8;
#[cfg(any(unix, windows))]
const BHF_CMP_RECORDS: u32 = 1 << 31;
#[cfg(any(unix, windows))]
const BHF_CMP_CAP: usize = 2048;
/// What an older driver sizes the ring's file to. It cuts a longer file back,
/// so of its records no more is read than this.
#[cfg(any(unix, windows))]
const BHF_CMP_FIXED_BYTES: usize = BHF_CMP_HEADER + BHF_CMP_CAP * cmplog::ring::FIXED_RECORD;

/// Arms the harness's comparison ring for one run of an input, and reads back
/// what that run compared. Mapped read and write, as the harness maps it.
#[cfg(any(unix, windows))]
pub(super) struct CmpShmReader {
    map: *mut u8,
    len: usize,
    path: PathBuf,
}

#[cfg(any(unix, windows))]
impl CmpShmReader {
    pub(super) fn new(extra_env: &[(String, String)]) -> Option<Self> {
        let (_, path) = extra_env.iter().find(|(k, _)| k == "BHF_CMP_SHM")?;
        let map = super::map_shared_file(path, BHF_CMP_BYTES)?;
        Some(Self {
            map,
            len: BHF_CMP_BYTES,
            path: PathBuf::from(path),
        })
    }

    /// Have the next run record its comparisons, into an empty ring. The
    /// harness does not empty the ring itself; it sees these stores before the
    /// input that follows them through the pipe.
    pub(super) fn arm(&self) {
        // SAFETY: `self.map` is a valid `BHF_CMP_BYTES` rw mapping; header is
        // the first 8 bytes.
        unsafe {
            std::ptr::write_volatile(self.map, 1u8);
            for i in 1..8 {
                std::ptr::write_volatile(self.map.add(i), 0u8);
            }
        }
    }

    /// Have the runs that follow record nothing.
    pub(super) fn disarm(&self) {
        // SAFETY: as above.
        unsafe {
            for i in 0..4 {
                std::ptr::write_volatile(self.map.add(i), 0u8);
            }
        }
    }

    /// The replacements the comparisons recorded since [`Self::arm`] suggest
    /// for `input`, the input that was run, in an order `seed` gives.
    ///
    /// The harness can write to the ring at any time: it is copied once, and
    /// every length in it is held to what was copied.
    pub(super) fn splices(&self, input: &[u8], seed: u64) -> Splices {
        let header = self.copy(4, 4);
        let used = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        if used & BHF_CMP_RECORDS != 0 {
            // The mapping ends where the file does, and an older driver, which
            // never sets the bit but whose target can, cut it back.
            let on_file = std::fs::metadata(&self.path)
                .map_or(0, |file| usize::try_from(file.len()).unwrap_or(usize::MAX));
            let records = (used & !BHF_CMP_RECORDS) as usize;
            let records = records.min(on_file.saturating_sub(BHF_CMP_HEADER));
            let records = self.copy(BHF_CMP_HEADER, records);
            return Splices::of(cmplog::ring::records(&records), input, seed);
        }
        let count = (used as usize).min(BHF_CMP_CAP);
        let records = self.copy(
            BHF_CMP_HEADER,
            (count * cmplog::ring::FIXED_RECORD).min(BHF_CMP_FIXED_BYTES - BHF_CMP_HEADER),
        );
        Splices::of(cmplog::ring::fixed_records(&records), input, seed)
    }

    /// Copy `len` bytes of the ring from byte `from`.
    fn copy(&self, from: usize, len: usize) -> Vec<u8> {
        let from = from.min(self.len);
        let mut bytes = vec![0u8; len.min(self.len - from)];
        // SAFETY: the mapping has `self.len` bytes, and `from + bytes.len()`
        // is at most that.
        unsafe {
            std::ptr::copy_nonoverlapping(self.map.add(from), bytes.as_mut_ptr(), bytes.len());
        }
        bytes
    }
}

#[cfg(any(unix, windows))]
impl Drop for CmpShmReader {
    fn drop(&mut self) {
        super::unmap_shared(self.map, self.len);
    }
}

#[cfg(not(any(unix, windows)))]
pub(super) struct CmpShmReader;

#[cfg(not(any(unix, windows)))]
impl CmpShmReader {
    pub(super) fn new(_extra_env: &[(String, String)]) -> Option<Self> {
        None
    }
    pub(super) fn arm(&self) {}
    pub(super) fn disarm(&self) {}
    pub(super) fn splices(&self, _input: &[u8], _seed: u64) -> Splices {
        Splices::default()
    }
}

/// Where a pool entry stands with the replacements its comparisons suggest.
#[derive(Debug, Default)]
pub(super) enum Suggested {
    /// Its comparisons were not recorded yet.
    #[default]
    Unknown,
    /// What is left to try of them.
    Left(Box<Splices>),
    /// There is nothing left to try.
    Tried,
}

impl Suggested {
    /// How many are left of those most likely to matter, and of the others.
    pub(super) fn left(&self) -> (usize, usize) {
        match self {
            Self::Left(splices) => (splices.strong_len(), splices.len() - splices.strong_len()),
            Self::Unknown | Self::Tried => (0, 0),
        }
    }

    fn footprint(&self) -> usize {
        match self {
            Self::Left(splices) => splices.footprint(),
            Self::Unknown | Self::Tried => 0,
        }
    }
}

/// The most memory the replacements not tried yet take over the whole pool.
/// Past it, a new entry keeps [`KEPT_PAST_BUDGET`] of its own.
const SUGGESTION_BUDGET: usize = 16 * 1024 * 1024;
/// How many replacements an entry keeps once the budget is spent: a random
/// pick of its likeliest ones.
const KEPT_PAST_BUDGET: usize = 64;

/// Who has an entry of the pool in a campaign of several workers
/// (`--workers`). Trying a replacement twice runs the same input twice, whichever
/// worker does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Holder {
    /// This run found it, or it is the only one that was given it, and tries all
    /// of its replacements.
    #[default]
    Itself,
    /// Every worker started with it, and tries its part of them.
    Everyone,
    /// It came from the worker that found it, which tries them all.
    AnotherWorker,
}

/// The memory the pool's [`Suggested`] replacements take, held to
/// [`SUGGESTION_BUDGET`], and which of them this run tries.
#[derive(Debug)]
pub(super) struct SuggestionBudget {
    held: usize,
    most: usize,
    /// Which worker of the campaign this run is, of how many.
    worker: (u32, u32),
}

impl Default for SuggestionBudget {
    fn default() -> Self {
        Self::of(SUGGESTION_BUDGET, (0, 1))
    }
}

impl SuggestionBudget {
    /// That of a run, which may be a worker of a campaign.
    pub(super) fn for_run() -> Self {
        let number = |name| std::env::var(name).ok()?.trim().parse::<u32>().ok();
        let worker = number(multicore_fuzz::WORKER_ID_ENV)
            .zip(number(multicore_fuzz::WORKER_COUNT_ENV))
            .filter(|(worker, workers)| worker < workers);
        Self::of(SUGGESTION_BUDGET, worker.unwrap_or((0, 1)))
    }

    fn of(most: usize, worker: (u32, u32)) -> Self {
        Self {
            held: 0,
            most,
            worker,
        }
    }

    /// Take in the replacements suggested for one entry, which `holder` has.
    pub(super) fn admit(&mut self, mut splices: Splices, holder: Holder) -> Suggested {
        let (worker, workers) = self.worker;
        match holder {
            Holder::Everyone if workers > 1 => splices.keep_part(worker, workers),
            Holder::AnotherWorker => return Suggested::Tried,
            Holder::Everyone | Holder::Itself => {}
        }
        if splices.is_empty() {
            return Suggested::Tried;
        }
        if self.held.saturating_add(splices.footprint()) > self.most {
            splices.truncate(KEPT_PAST_BUDGET);
        }
        self.held += splices.footprint();
        Suggested::Left(Box::new(splices))
    }

    /// The next child of `input`, the entry `suggested` belongs to: one of the
    /// likely replacements when `strong`, else one of the others. The memory is
    /// given back with the last.
    pub(super) fn next(
        &mut self,
        suggested: &mut Suggested,
        input: &[u8],
        strong: bool,
    ) -> Option<Vec<u8>> {
        let Suggested::Left(splices) = suggested else {
            return None;
        };
        let child = if strong {
            splices.next_strong(input)
        } else {
            splices.next_weak(input)
        };
        if splices.is_empty() {
            self.release(suggested);
        }
        child
    }

    /// Give up what is left of an entry's replacements: it is not mutated from
    /// again, or running it failed.
    pub(super) fn release(&mut self, suggested: &mut Suggested) {
        self.held = self.held.saturating_sub(suggested.footprint());
        *suggested = Suggested::Tried;
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use cmplog::ring::{FIXED_OPERAND, FIXED_RECORD};

    struct Ring {
        _dir: crate::test_support::TestDir,
        path: PathBuf,
        reader: CmpShmReader,
    }

    impl Ring {
        fn new(tag: &str) -> Self {
            let dir = crate::test_support::TestDir::new(&format!("rq-{tag}"));
            let path = dir.join("shm");
            std::fs::write(&path, vec![0u8; BHF_CMP_BYTES]).unwrap();
            let env = vec![("BHF_CMP_SHM".to_owned(), path.display().to_string())];
            let reader = CmpShmReader::new(&env).expect("map the ring");
            Self {
                _dir: dir,
                path,
                reader,
            }
        }

        /// Write `used` and then `records`, as a harness does.
        fn fill(&self, used: u32, records: &[u8]) {
            use std::io::{Seek, SeekFrom, Write};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&self.path)
                .unwrap();
            file.seek(SeekFrom::Start(4)).unwrap();
            file.write_all(&used.to_ne_bytes()).unwrap();
            file.write_all(records).unwrap();
        }

        fn header(&self) -> [u32; 2] {
            let bytes = std::fs::read(&self.path).unwrap();
            [0, 4].map(|at| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap()))
        }

        fn children(&self, input: &[u8]) -> Vec<Vec<u8>> {
            children(self.reader.splices(input, 1), input)
        }
    }

    fn children(splices: Splices, input: &[u8]) -> Vec<Vec<u8>> {
        let mut splices = splices;
        let mut children = Vec::new();
        while let Some(child) = splices
            .next_strong(input)
            .or_else(|| splices.next_weak(input))
        {
            children.push(child);
        }
        children
    }

    /// A record of the current driver's.
    fn record(site: u32, flags: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut record = site.to_ne_bytes().to_vec();
        record.extend_from_slice(&[flags, a.len() as u8, b.len() as u8, 0]);
        record.extend_from_slice(a);
        record.extend_from_slice(b);
        record.resize(record.len().next_multiple_of(4), 0);
        record
    }

    /// A record of an older driver's, its lengths as `len_a` and `len_b`.
    fn fixed(len_a: u8, len_b: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut record = vec![len_a, len_b];
        record.extend_from_slice(a);
        record.resize(2 + FIXED_OPERAND, 0);
        record.extend_from_slice(b);
        record.resize(FIXED_RECORD, 0);
        record
    }

    /// bhf's current driver says, by the top bit of the count, that the ring
    /// holds records of their own lengths, and how many bytes of them.
    #[test]
    fn the_records_of_the_current_driver_give_the_replacements() {
        let ring = Ring::new("records");
        let mut records = record(7, 5, b"\x34\x12\0\0", b"\xef\xbe\0\0");
        records.extend(record(0, 0, b"HTTP/1.0", b"HTTP/2"));
        ring.fill(BHF_CMP_RECORDS | records.len() as u32, &records);
        // Compared as 32 bits, and two bytes in the file, in either order.
        assert!(ring
            .children(b"..\x12\x34..")
            .contains(&b"..\xbe\xef..".to_vec()));
        assert!(ring
            .children(b"..\x34\x12..")
            .contains(&b"..\xef\xbe..".to_vec()));
        let request = b"GET / HTTP/1.0";
        assert_eq!(ring.children(request), [b"GET / HTTP/2".to_vec()]);

        // More records than the ring has room for, and a file an older driver
        // cut back to its own size: only what is there is read.
        ring.fill(BHF_CMP_RECORDS | (BHF_CMP_RECORDS - 1), &records);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&ring.path)
            .unwrap()
            .set_len(BHF_CMP_FIXED_BYTES as u64)
            .unwrap();
        assert_eq!(ring.children(request), [b"GET / HTTP/2".to_vec()]);
    }

    /// The fixed-size records of an older driver, a repeated one and an empty
    /// one among them.
    #[test]
    fn fixed_size_records_give_the_replacements() {
        let ring = Ring::new("fixed");
        let (from, to) = ([0x44, 0x33, 0x22, 0x11], [0x88, 0x77, 0x66, 0x55]);
        let mut records = fixed(4, 4, &from, &to);
        records.extend(fixed(4, 4, &from, &to));
        records.extend(fixed(0, 0, b"", b""));
        records.extend(fixed(3, 9, b"get", b"subscribe"));
        ring.fill(4, &records);
        let children = ring.children(b"\x44\x33\x22\x11 get");
        for child in [&b"\x88\x77\x66\x55 get"[..], b"\x44\x33\x22\x11 subscribe"] {
            assert_eq!(
                children.iter().filter(|c| c.as_slice() == child).count(),
                1,
                "{child:?} in {children:?}"
            );
        }
    }

    /// What a harness writes there is not to be trusted: a count past the
    /// ring's room and lengths past an operand's read nothing else.
    #[test]
    fn a_corrupt_ring_is_read_within_its_bounds() {
        let ring = Ring::new("clamp");
        let operand = [0x5a; FIXED_OPERAND];
        ring.fill(
            BHF_CMP_CAP as u32 + 9999,
            &fixed(200, 200, &operand, &[0xa5; FIXED_OPERAND]),
        );
        assert_eq!(ring.children(&operand), [vec![0xa5; FIXED_OPERAND]]);
        ring.fill(u32::MAX, &[0xff; 4096]);
        assert!(ring.children(&operand).is_empty());
    }

    #[test]
    fn arming_empties_the_ring_and_disarming_leaves_what_was_recorded() {
        let ring = Ring::new("arm");
        ring.fill(7, &[]);
        ring.reader.arm();
        let [armed, used] = ring.header();
        assert!(armed != 0 && used == 0, "{armed} {used}");
        ring.fill(3, &[]);
        ring.reader.disarm();
        assert_eq!(ring.header(), [0, 3]);
    }

    fn many(input: &[u8]) -> Splices {
        let words: Vec<[u8; 2]> = input
            .windows(2)
            .map(|pair| pair.try_into().unwrap())
            .collect();
        let records = words.iter().map(|word| cmplog::ring::Record {
            site: 0,
            integer: false,
            constant_a: false,
            constant_b: false,
            a: word,
            b: b"replacement",
        });
        Splices::of(records, input, 1)
    }

    /// Every replacement is handed out once, and the memory they took is free
    /// once the last one is.
    #[test]
    fn an_entry_is_through_with_its_replacements_after_the_last() {
        let input: Vec<u8> = (0..100).collect();
        let mut budget = SuggestionBudget::default();
        let mut suggested = budget.admit(many(&input), Holder::Itself);
        assert_eq!(suggested.left(), (99, 0));
        assert!(budget.next(&mut suggested, &input, false).is_none());
        let mut children = std::collections::HashSet::new();
        while let Some(child) = budget.next(&mut suggested, &input, true) {
            assert!(children.insert(child), "handed out twice");
            assert_eq!(budget.held > 0, children.len() < 99);
        }
        assert_eq!(children.len(), 99);
        assert!(matches!(suggested, Suggested::Tried));
        let none = budget.admit(Splices::default(), Holder::Itself);
        assert!(matches!(none, Suggested::Tried));
    }

    /// What every worker has is divided among them, and what one of them found is
    /// its own to try.
    #[test]
    fn the_workers_of_a_campaign_try_a_replacement_once() {
        let input: Vec<u8> = (0..100).collect();
        let tries = |worker, holder| {
            let mut budget = SuggestionBudget::of(SUGGESTION_BUDGET, worker);
            let mut suggested = budget.admit(many(&input), holder);
            let children: Vec<Vec<u8>> =
                std::iter::from_fn(|| budget.next(&mut suggested, &input, true)).collect();
            assert_eq!(budget.held, 0);
            children
        };
        for holder in [Holder::Itself, Holder::Everyone] {
            assert_eq!(tries((0, 1), holder).len(), 99);
        }
        let mut all: Vec<Vec<u8>> = (0..3)
            .flat_map(|worker| {
                assert!(tries((worker, 3), Holder::AnotherWorker).is_empty());
                assert_eq!(tries((worker, 3), Holder::Itself).len(), 99);
                tries((worker, 3), Holder::Everyone)
            })
            .collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 99);
        let each = tries((0, 3), Holder::Everyone).len();
        assert!((15..60).contains(&each), "{each}");
    }

    /// A pool of many entries does not hold every replacement of each.
    #[test]
    fn the_replacements_of_a_large_pool_stay_within_their_memory() {
        let input: Vec<u8> = (0..250).collect();
        let one = many(&input).footprint();
        let mut budget = SuggestionBudget::of(10 * one, (0, 1));
        let mut pool: Vec<Suggested> = (0..100)
            .map(|_| budget.admit(many(&input), Holder::Itself))
            .collect();
        assert!(pool[..10].iter().all(|entry| entry.left().0 == 249));
        assert!(pool[10..]
            .iter()
            .all(|entry| entry.left().0 == KEPT_PAST_BUDGET));
        let held: usize = pool.iter().map(Suggested::footprint).sum();
        assert_eq!(budget.held, held);
        assert!(held < 45 * one, "{held} of {one} each");
        for entry in &mut pool {
            budget.release(entry);
        }
        assert_eq!(budget.held, 0);
        assert!(pool.iter().all(|entry| entry.left() == (0, 0)));
    }
}
