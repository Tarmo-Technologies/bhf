// SPDX-License-Identifier: Apache-2.0

//! How the built-in engine makes the next input from an entry of its pool,
//! and how much of the run each way of making one gets.
//!
//! What finds something differs from target to target and changes within a
//! run: a parser of tagged records gives way to the values it compares with, a
//! compressor to random edits, a JSON parser to JSON. Every kept input is
//! counted for the way it was made, and the shares follow the counts.

use super::comparisons::SuggestionBudget;
use super::{PoolEntry, SequenceGeometry, StructuredInputMode};
use crate::fuzz_lineage::InputParents;
use fuzz_engine_builtin::grammar::{Derivation, Grammar};
use fuzz_engine_builtin::{Dictionary, MutationInput, MutationRng, MutatorConfig, MutatorSuite};

/// A way of making a child of a pool entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Making {
    /// Edits of the entry: random ones, and those of what is known of its
    /// structure (its arguments, its operations, its grammar tree).
    Edit,
    /// A replacement the entry's comparisons suggest, of the likeliest ones
    /// ([`cmplog::Splices::next_strong`]).
    Likely,
    /// Another replacement they suggest.
    Unlikely,
    /// An input in some common format, built from the dictionary's tokens
    /// without a look at the entry.
    Shape,
}

impl Making {
    const ALL: [Self; 4] = [Self::Edit, Self::Likely, Self::Unlikely, Self::Shape];

    /// What this way is taken to find before it has made many children,
    /// against what the run finds with all of them.
    fn expected(self) -> f64 {
        match self {
            Self::Edit => 1.0,
            Self::Likely => 4.0,
            Self::Unlikely => 0.5,
            Self::Shape => 0.25,
        }
    }

    /// The least share of the children it makes while it can make any, so
    /// that it is noticed when it begins to find something.
    fn least_share(self) -> f64 {
        match self {
            Self::Edit => 0.3,
            Self::Likely => 0.1,
            Self::Unlikely => 0.03,
            Self::Shape => 0.02,
        }
    }
}

/// How many children count as many: what is expected of a way of making them
/// weighs as much as what this many of its children found.
const EXPECTATION_RUNS: f64 = 512.0;
/// The finds after which the counts are halved, so that the shares follow
/// what the run finds now. By finds and not by runs: a run that finds nothing
/// for long has learnt nothing that should change them.
const FINDS_REMEMBERED: f64 = 128.0;

/// What each way of making children has made and found.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Makings {
    runs: [f64; Making::ALL.len()],
    finds: [f64; Making::ALL.len()],
}

impl Makings {
    /// Count a child made one way, and whether it found something.
    pub(super) fn ran(&mut self, making: Making, found: bool) {
        self.runs[making as usize] += 1.0;
        if found {
            self.finds[making as usize] += 1.0;
            if self.finds.iter().sum::<f64>() >= FINDS_REMEMBERED {
                for count in self.runs.iter_mut().chain(&mut self.finds) {
                    *count /= 2.0;
                }
            }
        }
    }

    /// How often a child made one way finds something: what it found, and
    /// where it made few children, what is expected of it.
    fn rate(&self, making: Making) -> f64 {
        let runs: f64 = self.runs.iter().sum();
        let finds: f64 = self.finds.iter().sum();
        let overall = (finds + 1.0) / (runs + EXPECTATION_RUNS);
        (self.finds[making as usize] + making.expected() * overall * EXPECTATION_RUNS)
            / (self.runs[making as usize] + EXPECTATION_RUNS)
    }

    /// The share of the children each of the ways that `can` be used gets.
    fn shares(&self, can: [bool; Making::ALL.len()]) -> [f64; Making::ALL.len()] {
        let mut shares = Making::ALL.map(|making| {
            if can[making as usize] {
                self.rate(making)
            } else {
                0.0
            }
        });
        // Twice: a share raised to its least takes from the others.
        for _ in 0..2 {
            let total: f64 = shares.iter().sum();
            for making in Making::ALL {
                if can[making as usize] {
                    let share = &mut shares[making as usize];
                    *share = (*share / total).max(making.least_share());
                }
            }
        }
        let total: f64 = shares.iter().sum();
        shares.map(|share| share / total)
    }

    /// One of the ways that `can` be used, by its share. An entry can always
    /// be edited.
    fn choose(&self, can: [bool; Making::ALL.len()], rng: &mut MutationRng) -> Making {
        if !Making::ALL[1..].iter().any(|making| can[*making as usize]) {
            return Making::Edit;
        }
        let mut at = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
        let shares = self.shares(can);
        for making in Making::ALL {
            let share = shares[making as usize];
            if can[making as usize] && at < share {
                return making;
            }
            at -= share;
        }
        Making::Edit
    }
}

/// What a run makes its children with, beside the pool.
pub(super) struct Materials<'a> {
    pub(super) dictionary: &'a Dictionary,
    /// The comparisons of an earlier run (`--cmplog-log`), for a harness that
    /// does not record its own for this one.
    pub(super) cmplog: Option<&'a cmplog::CmpLog>,
    pub(super) grammar: Option<&'a Grammar>,
    pub(super) sequence: Option<SequenceGeometry>,
    pub(super) structured: StructuredInputMode,
    /// How long a child may get for now (`--len-control`). An entry that is
    /// longer is not cut to it, and its children may get as long as it is.
    pub(super) grow_to: usize,
    /// How long any input may be (`--max-len`).
    pub(super) max_len: usize,
}

impl Materials<'_> {
    /// Whether the formats a child can be built in are left to the engine. A
    /// format the operator named is their word on what the target reads: it
    /// has its place among the edits, as large as the dictionary warrants.
    fn chooses_shapes(&self) -> bool {
        self.structured == StructuredInputMode::Auto
    }

    fn config(&self, making: Making, base_len: usize) -> MutatorConfig {
        let share = match making {
            Making::Shape => Some(1000),
            _ if self.chooses_shapes() => Some(0),
            _ => None,
        };
        MutatorConfig {
            generator_share: share,
            ..super::mutator_config(
                self.structured,
                self.grow_to.max(base_len).min(self.max_len),
            )
        }
    }
}

/// An input made from the pool.
pub(super) struct Child {
    pub(super) bytes: Vec<u8>,
    pub(super) parents: InputParents,
    /// The `--grammar` derivation tree whose sentence `bytes` is (#329).
    pub(super) tree: Option<Derivation>,
    pub(super) making: Making,
}

/// Make a child of the pool entry at `base`. A replacement its comparisons
/// suggest comes out of `budget`, and is not handed out again.
pub(super) fn make_child(
    pool: &mut [PoolEntry],
    base: usize,
    with: &Materials<'_>,
    makings: &Makings,
    budget: &mut SuggestionBudget,
    rng: &mut MutationRng,
) -> Child {
    let (likely, unlikely) = pool[base].suggested.left();
    let shapes = with.chooses_shapes() && !with.dictionary.is_empty();
    let making = makings.choose([true, likely > 0, unlikely > 0, shapes], rng);
    if let Making::Likely | Making::Unlikely = making {
        let entry = &mut pool[base];
        let child = budget.next(&mut entry.suggested, &entry.bytes, making == Making::Likely);
        // One that got too long is given up for an edit.
        return match child.filter(|child| !child.is_empty() && child.len() <= with.max_len) {
            Some(bytes) => Child {
                bytes,
                parents: InputParents::Mutated { base, donor: None },
                tree: None,
                making,
            },
            None => mutate(pool, base, with, Making::Edit, rng),
        };
    }
    mutate(pool, base, with, making, rng)
}

/// Another entry at random for the one at `base` to take from: one that is not
/// retired (a known crasher), else the base itself.
pub(super) fn donor(pool: &[PoolEntry], base: usize, rng: &mut MutationRng) -> usize {
    let usable = |index: &usize| *index != base && !pool[*index].retired();
    let start = rng.choose_index(pool.len()).unwrap_or(base);
    // Nearly always the first: few entries are retired.
    (0..pool.len())
        .map(|step| (start + step) % pool.len())
        .find(usable)
        .unwrap_or(base)
}

/// A child of the entry at `base` by the mutator: an edit of it, or a shape.
pub(super) fn mutate(
    pool: &[PoolEntry],
    base: usize,
    with: &Materials<'_>,
    making: Making,
    rng: &mut MutationRng,
) -> Child {
    let entry = &pool[base];
    let peer = donor(pool, base, rng);
    let mut input = MutationInput::new(&entry.bytes, with.dictionary).with_peer(&pool[peer].bytes);
    if let Some(spans) = entry.typed_spans.as_deref() {
        input = input.with_typed_spans(spans);
    }
    if let Some(log) = with.cmplog {
        input = input.with_cmplog(log);
    }
    if let Some(grammar) = with.grammar {
        // #329: the base's and the peer's derivation trees, for the tree
        // mutations.
        input = input
            .with_grammar(grammar)
            .with_grammar_trees(entry.tree.as_ref(), pool[peer].tree.as_ref());
    }
    // A sequence harness's op program lives in a fixed-stride control block, so
    // it can be described to the mutator as ordered spans instead of being
    // edited blind. Computed per base: the block sits at the end, so its offsets
    // move with the input's length.
    let sequence = with
        .sequence
        .and_then(|geometry| geometry.layout_for(&entry.bytes));
    if let Some(layout) = sequence.as_ref() {
        input = input.with_operation_sequence(layout);
    }
    // Built per mutation, so it has no earlier output to steer clear of.
    let suite = MutatorSuite::without_memory(with.config(making, entry.bytes.len()));
    match suite.mutate(&input, rng) {
        // AdaFuzz.Input.Load_From_Stdin exits the harness loop on empty input,
        // which leaves no event log behind and breaks first-run dogfooding when
        // no --seed-input is supplied. Guarantee at least one byte every time.
        Some(result) if !result.bytes.is_empty() => Child {
            parents: InputParents::from_mutation(
                base,
                result.from_peer.then_some(peer),
                result.kind,
            ),
            bytes: result.bytes,
            tree: result.tree,
            making,
        },
        _ => Child {
            bytes: vec![rng.next_u8()],
            parents: InputParents::Generated,
            tree: None,
            making,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::comparisons::Suggested;
    use crate::fuzz::pool::{Budget, Pool};
    use cmplog::ring::Record;

    const EVERY: [bool; 4] = [true; 4];

    fn after(counts: &[(Making, usize, usize)]) -> Makings {
        let mut makings = Makings::default();
        // Interleaved, as a run makes them.
        let most = counts.iter().map(|(_, runs, _)| *runs).max().unwrap_or(0);
        for run in 0..most {
            for (making, runs, finds) in counts {
                if run < *runs {
                    let found = *finds > 0 && run % (runs / finds) == 0;
                    makings.ran(*making, found);
                }
            }
        }
        makings
    }

    fn share(makings: &Makings, making: Making) -> f64 {
        makings.shares(EVERY)[making as usize]
    }

    #[test]
    fn a_run_begins_with_the_replacements_its_comparisons_suggest() {
        let makings = Makings::default();
        let shares = makings.shares(EVERY);
        assert!((shares.iter().sum::<f64>() - 1.0).abs() < 1e-9);
        assert!(share(&makings, Making::Likely) > 0.5, "{shares:?}");
        assert!(share(&makings, Making::Edit) > share(&makings, Making::Unlikely));
        assert!(share(&makings, Making::Unlikely) > share(&makings, Making::Shape));
        // What cannot be used gets nothing, and the others all there is.
        let without = makings.shares([true, false, false, true]);
        assert_eq!((without[1], without[2]), (0.0, 0.0));
        assert!((without[0] + without[3] - 1.0).abs() < 1e-9);
    }

    /// The shares follow what is found. Nothing is given up altogether, and
    /// what finds everything does not get everything.
    #[test]
    fn what_finds_more_makes_more() {
        let edits_find = after(&[
            (Making::Edit, 20_000, 60),
            (Making::Likely, 20_000, 2),
            (Making::Unlikely, 20_000, 1),
            (Making::Shape, 20_000, 0),
        ]);
        assert!(share(&edits_find, Making::Edit) > 0.75);
        assert!(share(&edits_find, Making::Shape) < 0.05);
        assert!(share(&edits_find, Making::Shape) >= 0.015);

        let shapes_find = after(&[
            (Making::Edit, 20_000, 2),
            (Making::Shape, 20_000, 60),
            (Making::Likely, 20_000, 0),
        ]);
        let shares = shapes_find.shares(EVERY);
        assert!(share(&shapes_find, Making::Shape) > 0.45, "{shares:?}");
        assert!(share(&shapes_find, Making::Edit) > 0.2, "{shares:?}");
        assert!(share(&shapes_find, Making::Likely) > 0.05, "{shares:?}");
    }

    /// A run that has found nothing for long keeps what it learnt; one that
    /// begins to find with something else follows that within a few hundred
    /// finds, however long it ran before.
    #[test]
    fn the_shares_follow_what_is_found_now() {
        let edit = |makings: &Makings| makings.shares([true, false, false, true])[0];
        let mut makings = after(&[(Making::Edit, 10_000, 100), (Making::Shape, 10_000, 1)]);
        let before = edit(&makings);
        assert!(before > 0.8, "{before}");
        for _ in 0..100_000 {
            makings.ran(Making::Edit, false);
            makings.ran(Making::Shape, false);
        }
        let plateau = edit(&makings);
        assert!((plateau - before).abs() < 0.1, "{before} {plateau}");
        for run in 0..40_000 {
            makings.ran(Making::Shape, run % 100 == 0);
            makings.ran(Making::Edit, false);
        }
        assert!(edit(&makings) < 0.5, "{}", edit(&makings));
        let finds: f64 = makings.finds.iter().sum();
        assert!(finds <= FINDS_REMEMBERED);
    }

    #[test]
    fn the_choice_follows_the_shares() {
        let makings = after(&[(Making::Edit, 5_000, 20), (Making::Shape, 5_000, 10)]);
        let mut rng = MutationRng::new(5);
        let mut chosen = [0usize; 4];
        for _ in 0..20_000 {
            chosen[makings.choose(EVERY, &mut rng) as usize] += 1;
        }
        for (count, share) in chosen.iter().zip(makings.shares(EVERY)) {
            let expected = share * 20_000.0;
            assert!((*count as f64 - expected).abs() < 400.0, "{chosen:?}");
        }
        // With nothing to choose from, the generator is left as it was.
        let mut same = rng.clone();
        assert_eq!(
            makings.choose([true, false, false, false], &mut rng),
            Making::Edit
        );
        assert_eq!(rng.next_u64(), same.next_u64());
    }

    fn materials(dictionary: &Dictionary) -> Materials<'_> {
        Materials {
            dictionary,
            cmplog: None,
            grammar: None,
            sequence: None,
            structured: StructuredInputMode::Auto,
            grow_to: 64,
            max_len: 256,
        }
    }

    /// An entry whose comparison of `a` with `b` was recorded.
    fn compared(bytes: &[u8], a: &[u8], b: &[u8]) -> PoolEntry {
        let record = Record {
            site: 1,
            integer: false,
            constant_a: false,
            constant_b: false,
            a,
            b,
        };
        let mut entry = PoolEntry::seed(bytes.to_vec());
        entry.suggested = SuggestionBudget::default()
            .admit(cmplog::Splices::of([record], bytes, 1), entry.holder);
        entry
    }

    /// The replacements are made once each, and the entry is edited from
    /// then on.
    #[test]
    fn a_replacement_is_made_once() {
        let mut pool = vec![compared(b"say MAGIC now", b"MAGIC", b"XYZZY")];
        let dictionary = Dictionary::default();
        let with = materials(&dictionary);
        let mut budget = SuggestionBudget::default();
        let mut rng = MutationRng::new(9);
        let children: Vec<Child> = (0..200)
            .map(|_| {
                make_child(
                    &mut pool,
                    0,
                    &with,
                    &Makings::default(),
                    &mut budget,
                    &mut rng,
                )
            })
            .collect();
        let made: Vec<&Child> = children
            .iter()
            .filter(|child| child.making != Making::Edit)
            .collect();
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].bytes, b"say XYZZY now");
        assert_eq!(
            made[0].parents,
            InputParents::Mutated {
                base: 0,
                donor: None
            }
        );
        assert!(matches!(pool[0].suggested, Suggested::Tried));
        assert!(children.iter().all(|child| !child.bytes.is_empty()));
    }

    /// Length control holds back growth, not the entry: one longer than the
    /// length reached so far is edited whole, and its children get no longer
    /// than it is. A replacement may be as long as any input may.
    #[test]
    fn an_entry_longer_than_the_length_reached_is_not_cut() {
        let long: Vec<u8> = (0..200).collect();
        let mut pool = vec![
            PoolEntry::seed(long.clone()),
            PoolEntry::seed(vec![7; 10]),
            compared(&[b"tag ", &long[..]].concat(), b"tag", &[b'x'; 30]),
            compared(&[b"tag ", &long[..]].concat(), b"tag", &[b'x'; 80]),
        ];
        let dictionary = Dictionary::default();
        let with = materials(&dictionary);
        let mut rng = MutationRng::new(11);
        let lengths = |pool: &[PoolEntry], base: usize, rng: &mut MutationRng| -> Vec<usize> {
            (0..2_000)
                .map(|_| mutate(pool, base, &with, Making::Edit, rng).bytes.len())
                .collect()
        };
        let of_long = lengths(&pool, 0, &mut rng);
        assert!(of_long.iter().all(|len| *len <= 200));
        assert!(of_long.iter().filter(|len| **len == 200).count() > 500);
        let of_short = lengths(&pool, 1, &mut rng);
        assert!(of_short.iter().all(|len| *len <= 64));
        assert!(of_short.iter().any(|len| *len > 20));

        let mut budget = SuggestionBudget::default();
        let mut replaced = |base: usize| {
            (0..100)
                .map(|_| {
                    make_child(
                        &mut pool,
                        base,
                        &with,
                        &Makings::default(),
                        &mut budget,
                        &mut rng,
                    )
                })
                .filter(|child| child.making != Making::Edit)
                .map(|child| child.bytes.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(replaced(2), [231]);
        assert!(replaced(3).is_empty(), "281 bytes are past --max-len");
    }

    /// The formats are left to what they find, unless the operator named one.
    #[test]
    fn a_format_the_operator_named_keeps_its_place_among_the_edits() {
        let tokens: Vec<String> = (0..64).map(|n| format!("token{n}")).collect();
        let dictionary = Dictionary::from_tokens(&tokens);
        let mut with = materials(&dictionary);
        let pool = vec![PoolEntry::seed(vec![7; 10]), PoolEntry::seed(vec![8; 10])];
        let mut rng = MutationRng::new(13);
        let mut generated = |with: &Materials<'_>, making: Making| {
            (0..1_000)
                .filter(|_| {
                    mutate(&pool, 0, with, making, &mut rng).parents == InputParents::Generated
                })
                .count()
        };
        assert_eq!(generated(&with, Making::Edit), 0);
        assert_eq!(generated(&with, Making::Shape), 1_000);
        with.structured = StructuredInputMode::Json;
        let json = generated(&with, Making::Edit);
        assert!((50..=600).contains(&json), "{json} of 1000");
        with.structured = StructuredInputMode::Off;
        assert_eq!(generated(&with, Making::Edit), 0);
    }

    /// A pool entry a fresh re-run showed to crash is a finding: nothing is
    /// taken from it, and nor is an entry its own donor while there is
    /// another.
    #[test]
    fn a_donor_is_another_entry_that_is_not_retired() {
        let seeds = (0..5).map(|n| vec![n]).collect();
        let limits = crate::fuzz::corpus_limits(1);
        let mut pool = Pool::of_seeds(seeds, limits, Budget::Time);
        let mut budget = SuggestionBudget::default();
        let mut rng = MutationRng::new(17);
        let mut donors = |pool: &[PoolEntry], base: usize| -> Vec<usize> {
            let mut donors: Vec<usize> = (0..200).map(|_| donor(pool, base, &mut rng)).collect();
            donors.sort_unstable();
            donors.dedup();
            donors
        };
        assert_eq!(donors(&pool, 1), [0, 2, 3, 4]);
        pool.retire(&[2], &mut budget);
        pool.retire(&[4], &mut budget);
        assert_eq!(donors(&pool, 1), [0, 3]);
        pool.retire(&[0], &mut budget);
        pool.retire(&[3], &mut budget);
        assert_eq!(donors(&pool, 1), [1]);
        assert_eq!(donors(&pool[..1], 0), [0]);
    }

    /// The donor is a parent of the children that took from it, and of no
    /// others.
    #[test]
    fn a_donor_is_a_parent_when_it_gave_something() {
        let pool = vec![
            PoolEntry::seed(vec![b'a'; 40]),
            PoolEntry::seed(vec![b'Z'; 40]),
        ];
        let dictionary = Dictionary::default();
        let with = materials(&dictionary);
        let mut rng = MutationRng::new(19);
        let mut took = 0;
        for _ in 0..2_000 {
            let child = mutate(&pool, 0, &with, Making::Edit, &mut rng);
            let InputParents::Mutated { base: 0, donor } = child.parents else {
                panic!("an edit of entry 0: {:?}", child.parents);
            };
            if donor == Some(1) {
                took += 1;
            } else {
                assert_eq!(donor, None);
                // A run of the donor's bytes came from the donor.
                assert!(!child.bytes.windows(8).any(|run| run == [b'Z'; 8]));
            }
        }
        assert!(took > 100, "{took} of 2000");
    }
}
