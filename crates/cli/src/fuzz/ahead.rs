// SPDX-License-Identifier: Apache-2.0

//! The inputs the builtin loop makes ahead of the answers to those before them.
//!
//! Nearly every input shows nothing new. To learn that of one takes a message
//! each way and two changes of the process that runs, which for a small target is
//! most of an execution's cost. So the loop makes several children of its pool
//! at once and leaves them where the harness finds them, and that runs them one
//! after another for as long as they show nothing (`bhf_run_ahead()` in
//! `c_runtime/bhf_driver.c`). Those have run, and that is all there is to know
//! of them. The one it stopped at is looked at like any other input, and then
//! the rest run.
//!
//! What an input shows changes what the loop makes next, and the inputs made
//! ahead know nothing of it. So their number follows what the run finds, as many
//! as have shown nothing since the last one that did, and once the pool has a new
//! entry they are dropped for others: the children of a new entry find the most.
//!
//! `BHF_RUN_AHEAD=0` turns it off.

use super::children::{Making, Makings};
use super::{CoverageTracker, ForkOutcome, ForkServer, InputLength};
use crate::fuzz_lineage::InputParents;
use fuzz_engine_builtin::grammar::Derivation;
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::time::Duration;

/// How many inputs are made ahead at most, and how many bytes they may have
/// together: `BHF_AHEAD_MOST` and `BHF_AHEAD_BYTES` in the driver.
const MOST: usize = 64;
pub(super) const BYTES: usize = 256 << 10;

/// What a harness is sent to run them, in place of the size of an input:
/// `BHF_AHEAD` in the driver.
pub(super) const FRAME: u32 = u32::MAX - 1;

/// How long the harness goes on with them: the loop has more to do than to make
/// inputs, and an end to keep.
pub(super) const TIME: Duration = Duration::from_millis(5);

/// And how much longer, at most: the clocks it asks move by a few milliseconds at
/// a time, and by 16 on Windows.
pub(super) const TIME_STEP: Duration = Duration::from_millis(16);

/// An input the loop made from its pool.
pub(super) struct Made {
    pub(super) bytes: Vec<u8>,
    pub(super) parents: InputParents,
    /// The `--grammar` derivation tree it is the sentence of (#329).
    pub(super) tree: Option<Derivation>,
    /// `None` for an entry of the pool itself, and for an extension's child.
    pub(super) making: Option<Making>,
}

/// Those that have not run, in their order.
pub(super) struct Ahead {
    made: VecDeque<Made>,
    bytes: usize,
    /// How many inputs have shown nothing since the last that did.
    quiet: usize,
    turned_off: bool,
}

impl Ahead {
    pub(super) fn for_run() -> Self {
        Self {
            made: VecDeque::new(),
            bytes: 0,
            quiet: 0,
            turned_off: std::env::var_os("BHF_RUN_AHEAD").is_some_and(|value| value == "0"),
        }
    }

    /// How many inputs to make now, with none left of those before: at least the
    /// one to run next.
    pub(super) fn wanted(&self) -> usize {
        if self.turned_off {
            1
        } else {
            self.quiet.clamp(1, MOST)
        }
    }

    pub(super) fn len(&self) -> usize {
        self.made.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.made.is_empty()
    }

    /// Whether another one would have to wait for a second round.
    pub(super) fn is_full(&self) -> bool {
        self.made.len() >= MOST || self.bytes >= BYTES
    }

    pub(super) fn push(&mut self, made: Made) {
        self.bytes += made.bytes.len();
        self.made.push_back(made);
    }

    pub(super) fn next(&mut self) -> Option<Made> {
        let made = self.made.pop_front()?;
        self.bytes -= made.bytes.len();
        Some(made)
    }

    /// An input ran, and the driver saw that it shows nothing new, or did not.
    pub(super) fn ran(&mut self, nothing_new: bool) {
        self.quiet = if nothing_new {
            self.quiet.saturating_add(1)
        } else {
            0
        };
    }

    /// The pool has a new entry: drop those made at random before it, each of which
    /// had an entry picked for it that `put_back` is told of. A replacement that
    /// the comparisons of an entry suggest is made once, so those stay.
    pub(super) fn begin_anew(&mut self, mut put_back: impl FnMut(usize)) {
        let bytes = &mut self.bytes;
        self.made.retain(|made| {
            let random = matches!(made.making, Some(Making::Edit | Making::Shape));
            if random {
                *bytes -= made.bytes.len();
                if let InputParents::Mutated { base, .. } = made.parents {
                    put_back(base);
                }
            }
            !random
        });
    }

    /// Another entry has the place in the pool of the one at `index`: what was
    /// made of that one is not a child of this one.
    pub(super) fn replaced(&mut self, index: usize) {
        for made in &mut self.made {
            if let InputParents::Mutated { base, donor } = &mut made.parents {
                if *base == index {
                    made.parents = InputParents::Generated;
                } else if *donor == Some(index) {
                    *donor = None;
                }
            }
        }
    }

    /// Have `server` run them, up to the first that shows something: those that
    /// showed nothing before it, and what became of that one, which is the
    /// [`Self::next`] now. If none does, it is the last one that ran.
    ///
    /// `None` when there are not two that it can run so, or that the run has
    /// `left` executions for.
    pub(super) fn run(
        &mut self,
        cov: &CoverageTracker,
        server: &mut ForkServer,
        left: usize,
    ) -> Option<(Vec<Made>, ForkOutcome)> {
        let count = self.fitting().min(left);
        if count < 2 {
            return None;
        }
        let area = cov.area_for_inputs()?;
        area.lay_out(self.made.iter().take(count).map(|made| &made.bytes[..]));
        cov.begin_run();
        let mut last = 0;
        let outcome = server.run_ahead(count, || {
            // The target can write there too: where that is no input's place, all
            // that is known is that the first one ran.
            last = Some(area.ran_last()).filter(|at| *at < count).unwrap_or(0);
            self.made.iter().take(last + 1).map(|made| &made.bytes[..])
        });
        let quiet: Vec<Made> = self.made.drain(..last).collect();
        self.bytes -= quiet.iter().map(|made| made.bytes.len()).sum::<usize>();
        self.quiet = self.quiet.saturating_add(quiet.len());
        Some((quiet, outcome))
    }

    /// How many of the next ones there is room for. The empty input, which ends
    /// the loop of some harnesses, is not run by one.
    fn fitting(&self) -> usize {
        let mut bytes = 0;
        self.made
            .iter()
            .take(MOST)
            .take_while(|made| {
                bytes += made.bytes.len();
                !made.bytes.is_empty() && bytes <= BYTES
            })
            .count()
    }
}

/// All that these inputs tell the loop about what to make next: that they ran.
pub(super) fn showed_nothing(
    quiet: &[Made],
    input_length: &mut InputLength,
    makings: &mut Makings,
) {
    for made in quiet {
        input_length.ran(false);
        if let Some(making) = made.making {
            makings.ran(making, false);
        }
    }
}

/// Where the driver looks for them: in the file that has what the run has seen
/// ([`super::COV_SEEN_ENV`]).
pub(super) struct Area<'a> {
    /// In the file's first page: which input runs, or ran last, how many there
    /// are, for how many milliseconds to go on, a word of the driver's
    /// ([`CoverageTracker::rounds_end_at_events`]), and then where each ends.
    words: *mut u32,
    /// The inputs, one after another.
    bytes: *mut u8,
    file: PhantomData<&'a CoverageTracker>,
}

/// The first of [`Area::words`] in the page, and the first of them that is the
/// end of an input.
const WORDS: usize = 4;
const ENDS: usize = 4;

impl<'a> Area<'a> {
    /// # Safety
    /// `file` is a writable mapping that is aligned to a page and outlives `'a`,
    /// and [`BYTES`] bytes of it, from `at` on, are for the inputs.
    pub(super) unsafe fn in_file(file: *mut u8, at: usize) -> Self {
        // SAFETY: both are within the mapping.
        unsafe {
            Self {
                words: file.cast::<u32>().add(WORDS),
                bytes: file.add(at),
                file: PhantomData,
            }
        }
    }

    fn put(&self, at: usize, word: usize) {
        let word = u32::try_from(word).unwrap_or(u32::MAX);
        debug_assert!(at < ENDS + MOST);
        // SAFETY: the word is in the mapping's first page (`Self::in_file`).
        unsafe { std::ptr::write_volatile(self.words.add(at), word) };
    }

    /// At most [`MOST`] inputs, of at most [`BYTES`] bytes.
    fn lay_out<'i>(&self, inputs: impl Iterator<Item = &'i [u8]>) {
        let (mut count, mut end) = (0, 0);
        for input in inputs {
            debug_assert!(count < MOST && end + input.len() <= BYTES);
            // SAFETY: the bytes are the mapping's, by the caller's count of them,
            // and no input is running that reads them.
            unsafe {
                std::ptr::copy_nonoverlapping(input.as_ptr(), self.bytes.add(end), input.len());
            }
            end += input.len();
            self.put(ENDS + count, end);
            count += 1;
        }
        self.put(0, 0);
        self.put(1, count);
        self.put(2, TIME.as_millis() as usize);
    }

    /// Which input ran last, as far as the file says.
    fn ran_last(&self) -> usize {
        // SAFETY: as in `put`.
        unsafe { std::ptr::read_volatile(self.words) as usize }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(bytes: &[u8]) -> Made {
        Made {
            bytes: bytes.to_vec(),
            parents: InputParents::Generated,
            tree: None,
            making: None,
        }
    }

    fn quiet_for(runs: usize) -> Ahead {
        let mut ahead = Ahead::for_run();
        for _ in 0..runs {
            ahead.ran(true);
        }
        ahead
    }

    #[test]
    fn as_many_are_made_as_have_shown_nothing() {
        for (quiet, wanted) in [(0, 1), (1, 1), (2, 2), (17, 17), (64, 64), (10_000, 64)] {
            assert_eq!(quiet_for(quiet).wanted(), wanted);
        }
        let mut ahead = quiet_for(1000);
        ahead.ran(false);
        assert_eq!(ahead.wanted(), 1);
    }

    #[test]
    fn a_round_is_what_there_is_room_for() {
        let mut ahead = quiet_for(1000);
        let half = vec![1; BYTES / 2];
        for bytes in [&half[..], &half, b"x", b"y"] {
            assert!(!ahead.is_full() || ahead.len() >= 2);
            ahead.push(made(bytes));
        }
        assert!(ahead.is_full());
        assert_eq!(ahead.fitting(), 2);
        assert_eq!(ahead.next().unwrap().bytes.len(), half.len());
        assert_eq!(ahead.fitting(), 3);
        assert!(!ahead.is_full());

        // One that has no room at all, and one with nothing in it, run alone.
        let mut ahead = quiet_for(1000);
        ahead.push(made(&vec![1; BYTES + 1]));
        ahead.push(made(b"x"));
        assert_eq!(ahead.fitting(), 0);
        ahead.next();
        ahead.push(made(b""));
        ahead.push(made(b"z"));
        assert_eq!(ahead.fitting(), 1);
        ahead.next();
        assert_eq!(ahead.fitting(), 0);
        for _ in 0..2 {
            ahead.next().unwrap();
        }
        assert!(ahead.next().is_none() && ahead.is_empty());

        let mut ahead = quiet_for(1000);
        for _ in 0..MOST {
            assert!(!ahead.is_full());
            ahead.push(made(b"x"));
        }
        assert!(ahead.is_full());
        assert_eq!(ahead.fitting(), MOST);
    }

    /// The loop learns from those as if it had run each by itself: the children
    /// may get longer after so many that showed nothing, and a way of making them
    /// that finds nothing is used less.
    #[test]
    fn those_that_showed_nothing_count_as_runs() {
        let quiet: Vec<Made> = (0..100)
            .map(|_| Made {
                making: Some(Making::Likely),
                ..made(b"x")
            })
            .chain([made(b"x")])
            .collect();
        let mut length = InputLength::from_seeds([8].into_iter(), 101, 4096);
        let start = length.now();
        let (mut makings, mut one_by_one) = (Makings::default(), Makings::default());
        showed_nothing(&quiet[1..], &mut length, &mut makings);
        assert_eq!(length.now(), start);
        showed_nothing(&quiet[..1], &mut length, &mut makings);
        assert_eq!(length.now(), start * 2);
        for _ in 0..100 {
            one_by_one.ran(Making::Likely, false);
        }
        assert_eq!(makings, one_by_one);
        assert_ne!(makings, Makings::default());
    }

    /// The layout the driver reads.
    #[test]
    fn the_inputs_lie_one_after_another_in_the_file() {
        const AT: usize = 8192;
        let mut file = vec![0u32; (AT + BYTES) / 4];
        // SAFETY: a buffer of that size, that outlives the area.
        let area = unsafe { Area::in_file(file.as_mut_ptr().cast(), AT) };
        area.put(0, 7);
        area.lay_out([&b"one"[..], b"", b"three"].into_iter());
        assert_eq!(area.ran_last(), 0);
        area.put(0, 2);
        assert_eq!(area.ran_last(), 2);
        assert_eq!(file[4..11], [2, 3, 5, 0, 3, 3, 8]);
        let bytes: Vec<u8> = file[AT / 4..AT / 4 + 2]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect();
        assert_eq!(bytes, b"onethree");
    }

    #[test]
    fn a_new_entry_is_not_kept_waiting_by_random_children() {
        let mut ahead = quiet_for(1000);
        let of = |base| InputParents::Mutated { base, donor: None };
        for (parents, making, bytes) in [
            (of(1), Some(Making::Edit), &b"edit"[..]),
            (of(2), Some(Making::Likely), b"likely"),
            (of(1), Some(Making::Shape), b"shape"),
            (InputParents::Generated, Some(Making::Shape), b"another"),
            (of(4), Some(Making::Unlikely), b"unlikely"),
            (InputParents::Queued(3), None, b"itself"),
        ] {
            ahead.push(Made {
                parents,
                making,
                ..made(bytes)
            });
        }
        let mut put_back = Vec::new();
        ahead.begin_anew(|base| put_back.push(base));
        assert_eq!(put_back, [1, 1]);
        assert_eq!(ahead.bytes, "likelyunlikelyitself".len());
        let left: Vec<Vec<u8>> = std::iter::from_fn(|| ahead.next())
            .map(|made| made.bytes)
            .collect();
        assert_eq!(left, [&b"likely"[..], b"unlikely", b"itself"]);
        assert_eq!(ahead.bytes, 0);
    }

    #[test]
    fn a_child_has_no_other_parent_than_its_own() {
        let mut ahead = quiet_for(1000);
        for (base, donor) in [(3, None), (4, Some(3)), (5, Some(4))] {
            ahead.push(Made {
                parents: InputParents::Mutated { base, donor },
                ..made(b"x")
            });
        }
        ahead.replaced(3);
        let parents: Vec<_> = std::iter::from_fn(|| ahead.next())
            .map(|made| made.parents)
            .collect();
        let of = |base, donor| InputParents::Mutated { base, donor };
        assert_eq!(
            parents,
            [InputParents::Generated, of(4, None), of(5, Some(4))]
        );
    }
}
