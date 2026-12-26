// SPDX-License-Identifier: Apache-2.0

//! The builtin engine's pool: the inputs it has kept and makes children of,
//! and how it shares the run among them.
//!
//! Every execution picks an entry to make a child of, each in proportion to
//! its weight:
//!
//! - What it showed that was new when it was kept, its energy, over how many
//!   children were made of it since (#382). Around an input that found much
//!   there is much to find, until that was done.
//! - In a run whose budget is time, over how long it takes to run too. A target
//!   can take a thousand times longer over one input than over another, and a
//!   few slow entries, picked as often as the others, have nearly all of the
//!   run. Measured on six libraries, 30 s of CPU time each: two to four times
//!   the executions on the three with slow entries, and 2% more edges.
//! - Whether it is the way to an edge: of those that hit it, the one that is
//!   quick and short. As the run goes on it finds a quicker or a shorter way to
//!   most of what an early entry reached, and an entry that is the way to
//!   nothing any more has a tenth of its weight. 1.5% more edges on the same
//!   six.
//!
//! In a run whose budget is a number of executions (`--iterations` with no
//! `--time`) a slow child costs what a quick one does, and the time is left
//! out: such a run is the same each time for the same `--rng-seed`.

use super::comparisons::{Suggested, SuggestionBudget};
use super::CorpusLimits;
use fuzz_engine_builtin::MutationRng;
use std::time::Duration;

/// How many selections of an entry a child that crashed or hung counts as: it
/// costs a run in a process of its own and a harness start, which is the time
/// of a hundred runs that end well, and is seldom something new.
const STOPPED_RUN_SELECTIONS: u64 = 32;

/// What is left of the weight of an entry that is the way to no edge.
const NO_WAY: f64 = 0.1;

/// From what time on a child counts by the time it took ([`Pool::child_took`]). Less
/// can be a wait for the CPU.
const SLOW_CHILD: Duration = Duration::from_millis(50);

/// How many times as long as the others an entry can take before its share of the
/// run's time stops growing: the picks go by the root of a weight, so one that takes
/// a hundred times as long has a tenth of the picks and ten times the time.
const FAR: u32 = 100;

/// The least time an entry is taken to need. What the loop does around an
/// execution takes about as long.
const SHORTEST: Duration = Duration::from_micros(5);
/// And the most.
const LONGEST: Duration = Duration::from_secs(60);

/// One corpus entry in the builtin engine's mutation pool.
pub(super) struct PoolEntry {
    pub(super) bytes: Vec<u8>,
    /// #400: what is left to try of the replacements its comparisons suggest.
    pub(super) suggested: Suggested,
    /// The spans of the entry's decoded scalar arguments (#299), from the
    /// harness's `arg-layout.json`; `None` until first selected.
    pub(super) typed_spans: Option<Vec<fuzz_engine_builtin::TypedSpan>>,
    /// The `--grammar` derivation tree whose sentence `bytes` is (#329), for
    /// an input a grammar derivation or tree mutation made: its children are
    /// mostly tree mutations, which keep them sentences of the grammar.
    pub(super) tree: Option<fuzz_engine_builtin::grammar::Derivation>,
    standing: Standing,
}

/// What an entry's weight is made of. It changes through the [`Pool`], which
/// weighs the entry again.
#[derive(Debug, Clone, Copy)]
struct Standing {
    /// #382 entropic energy: coverage novelty this entry contributed.
    energy: u32,
    /// #382: how many times this entry has seeded a mutation.
    selections: u64,
    /// How long it takes to run, where that is known.
    time: Option<Duration>,
    /// How many edges it is the [`Way`] to, where it is known which it hits.
    holds: Option<usize>,
    /// It crashes ([`super::stops_the_harness`]), in its own run or in a
    /// fresh-process re-run (#416): it is a finding, so it is neither mutated
    /// from nor saved in the queue. Kept in place so every other entry keeps
    /// its pool index.
    retired: bool,
}

impl PoolEntry {
    /// An input the run starts from.
    pub(super) fn seed(bytes: Vec<u8>) -> Self {
        Self::kept(bytes, 1, None)
    }

    /// An input the run keeps, that showed `energy` of what is new and took
    /// `time`.
    pub(super) fn kept(bytes: Vec<u8>, energy: u32, time: Option<Duration>) -> Self {
        Self {
            bytes,
            suggested: Suggested::Unknown,
            typed_spans: None,
            tree: None,
            standing: Standing {
                energy,
                selections: 0,
                time,
                holds: None,
                retired: false,
            },
        }
    }

    /// Whether it is a finding rather than an input to make others from.
    pub(super) fn retired(&self) -> bool {
        self.standing.retired
    }

    /// What it takes of the pool's bytes.
    fn footprint(&self) -> usize {
        self.bytes.len() + self.tree.as_ref().map_or(0, |tree| tree.footprint())
    }
}

/// What a run's budget is, which is what its entries cost it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Budget {
    /// `--time`.
    Time,
    /// `--iterations` alone.
    Executions,
}

/// The entry to reach an edge by: it costs the least of those that hit it.
#[derive(Debug, Clone, Copy)]
struct Way {
    entry: usize,
    cost: u64,
}

/// The pool: see the module's documentation.
pub(super) struct Pool {
    entries: Vec<PoolEntry>,
    weights: Weights,
    /// By edge, for those an entry of the pool is known to hit.
    ways: Vec<Option<Way>>,
    bytes: usize,
    limits: CorpusLimits,
    budget: Budget,
    /// About how long its entries take, for one that is not known of.
    typical: Duration,
    /// Its logarithm, whose mean it is: one that takes a thousand times as long as
    /// the others counts no more than each of them.
    typical_log: Option<f64>,
}

impl std::ops::Deref for Pool {
    type Target = [PoolEntry];

    fn deref(&self) -> &[PoolEntry] {
        &self.entries
    }
}

impl std::ops::DerefMut for Pool {
    fn deref_mut(&mut self) -> &mut [PoolEntry] {
        &mut self.entries
    }
}

impl Pool {
    /// The pool of a run that starts from `seeds`, whatever its `limits`.
    pub(super) fn of_seeds(seeds: Vec<Vec<u8>>, limits: CorpusLimits, budget: Budget) -> Self {
        let mut pool = Self {
            entries: Vec::with_capacity(seeds.len()),
            weights: Weights::default(),
            ways: Vec::new(),
            bytes: 0,
            limits,
            budget,
            typical: SHORTEST,
            typical_log: None,
        };
        for seed in seeds {
            pool.push(PoolEntry::seed(seed));
        }
        pool
    }

    /// The bytes its entries hold.
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Pick an entry to make a child of.
    pub(super) fn pick(&mut self, rng: &mut MutationRng) -> usize {
        let index = self.weights.choose(rng);
        if let Some(entry) = self.entries.get_mut(index) {
            entry.standing.selections = entry.standing.selections.saturating_add(1);
            self.weigh(index);
        }
        index
    }

    /// The child that the entry at `index` was picked for does not run.
    pub(super) fn put_back(&mut self, index: usize) {
        let standing = &mut self.entries[index].standing;
        standing.selections = standing.selections.saturating_sub(1);
        self.weigh(index);
    }

    /// The entry at `index`, one the run started from, was run: what it showed
    /// that was new, how long it took, and which `edges` it hit (a byte for
    /// each, 0 for one it did not) where that is known.
    pub(super) fn seed_ran(
        &mut self,
        index: usize,
        energy: u32,
        time: Option<Duration>,
        edges: Option<&[u8]>,
    ) {
        self.timed(time);
        let standing = &mut self.entries[index].standing;
        standing.energy = energy;
        standing.time = time;
        self.reaches(index, edges);
        self.weigh(index);
    }

    /// A child of the entry at `base` crashed or hung. An entry most of whose
    /// children do, as others did before, would take most of the run's time.
    pub(super) fn child_stopped(&mut self, base: usize) {
        let standing = &mut self.entries[base].standing;
        standing.selections = standing.selections.saturating_add(STOPPED_RUN_SELECTIONS);
        self.weigh(base);
    }

    /// A child of the entry at `base` took `time`, and ended well. A child is taken to
    /// need what its parent does, and most do. But one can have a target reserve a
    /// gigabyte that takes a few bytes itself, and others of the same parent will, too.
    /// So it counts as the children that its parent could have had in that time.
    pub(super) fn child_took(&mut self, base: usize, time: Duration) {
        if time < SLOW_CHILD || !matches!(self.budget, Budget::Time) {
            return;
        }
        let typical = self.typical;
        let standing = &mut self.entries[base].standing;
        let parents = standing.time.unwrap_or(typical).clamp(SHORTEST, LONGEST);
        let children = time.min(LONGEST).as_nanos() / parents.as_nanos();
        let children = u64::try_from(children).unwrap_or(u64::MAX);
        standing.selections = standing
            .selections
            .saturating_add(children.saturating_sub(1));
        self.weigh(base);
    }

    /// An entry that crashes is a finding, not a mutation base or a queue
    /// entry: retire every copy of `input`.
    pub(super) fn retire(&mut self, input: &[u8], suggestions: &mut SuggestionBudget) {
        for index in 0..self.entries.len() {
            let entry = &mut self.entries[index];
            if entry.bytes == input {
                entry.standing.retired = true;
                suggestions.release(&mut entry.suggested);
                self.leaves(index);
                self.weigh(index);
            }
        }
    }

    /// Whether `entry` fits, with none making room for it.
    pub(super) fn has_room_for(&self, entry: &PoolEntry) -> bool {
        self.entries.len() < self.limits.entries
            && self.bytes.saturating_add(entry.footprint()) <= self.limits.bytes
    }

    /// Keep `entry`, which hits `edges` (as in [`Self::seed_ran`]), and say at
    /// which index. In a full pool it takes the place of the entry the run is
    /// least likely to pick, a retired one first. Not kept, where that does not
    /// make enough room.
    pub(super) fn keep(
        &mut self,
        entry: PoolEntry,
        edges: Option<&[u8]>,
        suggestions: &mut SuggestionBudget,
    ) -> Option<usize> {
        self.timed(entry.standing.time);
        if self.has_room_for(&entry) {
            self.push(entry);
            let index = self.entries.len() - 1;
            self.reaches(index, edges);
            self.weigh(index);
            return Some(index);
        }
        let index = self.weights.lightest()?;
        let freed = self.entries[index].footprint();
        if (self.bytes - freed).saturating_add(entry.footprint()) > self.limits.bytes {
            return None;
        }
        self.bytes = self.bytes - freed + entry.footprint();
        self.leaves(index);
        let mut left = std::mem::replace(&mut self.entries[index], entry);
        suggestions.release(&mut left.suggested);
        self.reaches(index, edges);
        self.weigh(index);
        Some(index)
    }

    /// The entry at `index` hits `edges`: it is the way to those that no other
    /// gets to for less.
    fn reaches(&mut self, index: usize, edges: Option<&[u8]>) {
        let Some(edges) = edges else {
            return;
        };
        if self.ways.len() < edges.len() {
            self.ways.resize(edges.len(), None);
        }
        let cost = self.cost(&self.entries[index]);
        let mut holds = 0;
        let mut overtaken = Vec::new();
        let hit = edges
            .iter()
            .zip(&mut self.ways)
            .filter(|(hits, _)| **hits != 0);
        for (_, way) in hit {
            if way.is_some_and(|way| way.cost <= cost) {
                continue;
            }
            holds += 1;
            let Some(before) = way.replace(Way { entry: index, cost }) else {
                continue;
            };
            if let Some(left @ 1..) = &mut self.entries[before.entry].standing.holds {
                *left -= 1;
                if *left == 0 {
                    overtaken.push(before.entry);
                }
            }
        }
        self.entries[index].standing.holds = Some(holds);
        for index in overtaken {
            self.weigh(index);
        }
    }

    /// The entry at `index` goes. Which others hit the edges it was the way to
    /// is not known: the next one kept that does is the way to them.
    fn leaves(&mut self, index: usize) {
        if let Some(1..) = self.entries[index].standing.holds.replace(0) {
            for way in &mut self.ways {
                if way.is_some_and(|way| way.entry == index) {
                    *way = None;
                }
            }
        }
    }

    /// What a child of `entry` costs. In a long input, more of what a mutation
    /// changes is of no matter.
    fn cost(&self, entry: &PoolEntry) -> u64 {
        let time = match self.budget {
            Budget::Time => {
                let time = entry.standing.time.unwrap_or(self.typical);
                time.clamp(SHORTEST, LONGEST).as_nanos() as u64
            }
            Budget::Executions => 1,
        };
        time.saturating_mul(entry.bytes.len() as u64 + 16)
    }

    fn push(&mut self, entry: PoolEntry) {
        self.bytes += entry.footprint();
        self.weights.push(self.weight(&entry.standing));
        self.entries.push(entry);
    }

    /// Take the weight of the entry at `index` again.
    fn weigh(&mut self, index: usize) {
        let weight = self.weight(&self.entries[index].standing);
        self.weights.set(index, weight);
    }

    fn weight(&self, standing: &Standing) -> u64 {
        match self.budget {
            Budget::Time => {
                let time = standing.time.unwrap_or(self.typical);
                weight(standing, Some(time), self.typical)
            }
            Budget::Executions => weight(standing, None, self.typical),
        }
    }

    /// About how long an entry takes.
    pub(super) fn typical_time(&self) -> Duration {
        self.typical
    }

    /// The longest that an entry takes, of those it is known of.
    pub(super) fn longest_time(&self) -> Option<Duration> {
        self.iter().filter_map(|entry| entry.standing.time).max()
    }

    /// One more entry takes `time`.
    fn timed(&mut self, time: Option<Duration>) {
        if let Some(time) = time {
            let log = time.clamp(SHORTEST, LONGEST).as_secs_f64().ln();
            let typical = self
                .typical_log
                .map_or(log, |typical| (typical * 7.0 + log) / 8.0);
            self.typical_log = Some(typical);
            self.typical = Duration::from_secs_f64(typical.exp());
        }
    }
}

/// An entry's selection weight, or none once it is retired: a retired entry (a
/// known crasher) is never picked while another is left. `time` is what the
/// entry takes, where the run's budget is time, and `typical` what the others do.
///
/// Never less than 1 for the others: once every weight had come down to none,
/// after some millions of executions, the pick was uniform, over the retired
/// entries too.
fn weight(standing: &Standing, time: Option<Duration>, typical: Duration) -> u64 {
    if standing.retired {
        return 0;
    }
    let mut share = (f64::from(standing.energy) + 1.0) / (standing.selections as f64 + 1.0);
    if standing.holds == Some(0) {
        share *= NO_WAY;
    }
    // The weights lie far apart: an entry just found that reached hundreds of
    // edges in a few microseconds, and one picked a million times that takes a
    // second. The units are small enough for the last of them.
    let weight = match time {
        Some(time) => {
            let time = time.clamp(SHORTEST, LONGEST).as_secs_f64();
            let far = (typical * FAR).as_secs_f64();
            share * 1024.0 / time * (far / time).min(1.0)
        }
        None => share * 1_048_576.0,
    };
    (weight as u64).max(1)
}

/// The pool's selection weights in a Fenwick tree. Every execution picks an
/// entry, and a pick that weighed the whole pool again cost a division per
/// entry: with tens of thousands of entries, more than the execution itself.
/// Here a pick, and the update after one, is O(log n).
#[derive(Default)]
struct Weights {
    /// Each entry's weight, by pool index.
    weights: Vec<u64>,
    /// `tree[i]` is the sum of the weights of the `lowest_set_bit(i + 1)`
    /// entries that end at index `i`.
    tree: Vec<u64>,
    total: u64,
}

impl Weights {
    /// Add the weight of an entry pushed onto the pool.
    fn push(&mut self, weight: u64) {
        let node = self.weights.len() + 1;
        let covered = node & node.wrapping_neg();
        let mut sum = weight;
        let mut child = node - 1;
        while child > node - covered {
            sum += self.tree[child - 1];
            child -= child & child.wrapping_neg();
        }
        self.weights.push(weight);
        self.tree.push(sum);
        self.total += weight;
    }

    /// Set the weight of the entry at `index`.
    fn set(&mut self, index: usize, weight: u64) {
        let old = std::mem::replace(&mut self.weights[index], weight);
        if old == weight {
            return;
        }
        self.total = self.total - old + weight;
        let mut node = index + 1;
        while node <= self.tree.len() {
            self.tree[node - 1] = self.tree[node - 1] - old + weight;
            node += node & node.wrapping_neg();
        }
    }

    /// The first index whose weights, summed from the first entry's, exceed
    /// `r`: an entry of no weight is never it. `r` is below the total.
    fn index_at(&self, mut r: u64) -> usize {
        let mut index = 0;
        let mut step = self.tree.len().next_power_of_two();
        while step > 0 {
            let next = index + step;
            if next <= self.tree.len() && self.tree[next - 1] <= r {
                index = next;
                r -= self.tree[next - 1];
            }
            step >>= 1;
        }
        index
    }

    /// Pick an index by weight; uniformly when no entry has any, and 0 when
    /// there is no entry.
    fn choose(&self, rng: &mut MutationRng) -> usize {
        if self.weights.is_empty() {
            return 0;
        }
        if self.total == 0 {
            return rng.choose_index(self.weights.len()).unwrap_or(0);
        }
        self.index_at(rng.next_u64() % self.total)
    }

    /// The entry of least weight, the oldest of them.
    fn lightest(&self) -> Option<usize> {
        (0..self.weights.len()).min_by_key(|index| self.weights[*index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOMY: CorpusLimits = CorpusLimits {
        entries: 1 << 20,
        bytes: 1 << 30,
    };

    fn micros(micros: u64) -> Option<Duration> {
        Some(Duration::from_micros(micros))
    }

    /// A run's edges, a byte for each: those of `hit` are hit.
    fn edges(hit: &[usize]) -> Vec<u8> {
        let mut edges = vec![0; 64];
        for edge in hit {
            edges[*edge] = 1;
        }
        edges
    }

    /// The pick as it is defined, over the whole pool.
    fn pick_over_all(pool: &Pool, rng: &mut MutationRng) -> usize {
        let weights: Vec<u64> = pool.weights.weights.clone();
        for (entry, weight) in pool.iter().zip(&weights) {
            // One whose time is not known, or can be far longer than the
            // others', is weighed by theirs, which go on changing.
            let quick = |time: Duration| time <= SHORTEST * FAR;
            if entry.standing.time.is_some_and(quick) || pool.budget == Budget::Executions {
                assert_eq!(*weight, pool.weight(&entry.standing));
            }
        }
        let total: u64 = weights.iter().sum();
        if total == 0 {
            return rng.choose_index(pool.len()).unwrap_or(0);
        }
        let mut r = rng.next_u64() % total;
        weights
            .iter()
            .position(|weight| {
                let here = r < *weight;
                r = r.wrapping_sub(*weight);
                here
            })
            .expect("below the total")
    }

    /// How often each entry is picked in `picks` picks.
    fn picked(pool: &mut Pool, picks: usize) -> Vec<usize> {
        let mut rng = MutationRng::new(0xC0FFEE);
        let mut counts = vec![0; pool.len()];
        for _ in 0..picks {
            counts[pool.pick(&mut rng)] += 1;
        }
        counts
    }

    /// An entry that was picked for a child that did not run is as it was.
    #[test]
    fn a_pick_that_came_to_nothing_does_not_count() {
        let mut pool = Pool::of_seeds(vec![vec![0], vec![1]], ROOMY, Budget::Executions);
        let weights = pool.weights.weights.clone();
        let index = pool.pick(&mut MutationRng::new(1));
        assert_ne!(pool.weights.weights, weights);
        pool.put_back(index);
        assert_eq!(pool.weights.weights, weights);
        assert_eq!(pool[index].standing.selections, 0);
        pool.put_back(index);
        assert_eq!(pool.weights.weights, weights);
    }

    /// Over a pool that grows, fills, is picked from and has entries retired,
    /// as the loop's does, every pick is the index the pick over the whole
    /// pool gives, and the two draw from the generator alike.
    #[test]
    fn the_weight_tree_picks_what_the_pick_over_the_whole_pool_picks() {
        for (seed, budget) in [
            (1u64, Budget::Time),
            (2, Budget::Executions),
            (3, Budget::Time),
        ] {
            let limits = CorpusLimits {
                entries: 1200,
                bytes: 1 << 20,
            };
            let mut ops = MutationRng::new(seed);
            let mut tree_rng = MutationRng::new(seed ^ 0x5eed);
            let mut pool_rng = tree_rng.clone();
            let mut pool = Pool::of_seeds(vec![vec![0]], limits, budget);
            let mut suggestions = SuggestionBudget::default();
            let mut replaced = 0;
            for step in 0..6000usize {
                match ops.next_u64() % 16 {
                    // A new entry, of any energy the loop awards (some of none).
                    0..=4 => {
                        let energy = match ops.next_u64() % 4 {
                            0 => 0,
                            1 => 1,
                            2 => (ops.next_u64() % 64) as u32,
                            _ => 4096,
                        };
                        let time = match ops.next_u64() % 4 {
                            0 => None,
                            1 => micros(0),
                            2 => micros(ops.next_u64() % 1000),
                            _ => micros(ops.next_u64() % 10_000_000),
                        };
                        let before = pool.len();
                        let bytes = step.to_le_bytes().to_vec();
                        let hit = [ops.next_u64() % 64, ops.next_u64() % 64];
                        let hit = edges(&hit.map(|edge| edge as usize));
                        let index = pool
                            .keep(
                                PoolEntry::kept(bytes.clone(), energy, time),
                                (step % 5 != 0).then_some(&hit),
                                &mut suggestions,
                            )
                            .unwrap();
                        assert_eq!(pool[index].bytes, bytes);
                        replaced += usize::from(pool.len() == before);
                    }
                    // An entry is retired (sometimes every one that is left).
                    5 => {
                        let index = (ops.next_u64() as usize) % pool.len();
                        let input = pool[index].bytes.clone();
                        pool.retire(&input, &mut suggestions);
                    }
                    6 if step % 1500 == 1499 => {
                        for index in 0..pool.len() {
                            let input = pool[index].bytes.clone();
                            pool.retire(&input, &mut suggestions);
                        }
                    }
                    7 => {
                        let index = (ops.next_u64() as usize) % pool.len();
                        pool.child_stopped(index);
                    }
                    _ => {}
                }
                for (index, entry) in pool.iter().enumerate() {
                    let held = |way: &&Option<Way>| way.is_some_and(|way| way.entry == index);
                    let held = pool.ways.iter().filter(held).count();
                    assert_eq!(entry.standing.holds.unwrap_or(0), held, "step {step}");
                    assert!(!entry.retired() || held == 0);
                }
                let expected = pick_over_all(&pool, &mut pool_rng);
                assert_eq!(
                    pool.pick(&mut tree_rng),
                    expected,
                    "seed {seed}, step {step}, pool of {}",
                    pool.len()
                );
                assert_eq!(tree_rng.next_u64(), pool_rng.next_u64(), "same draws");
            }
            assert_eq!(pool.len(), limits.entries, "the pool filled");
            assert!(replaced > 100, "{replaced}");
            let held: usize = pool.iter().map(PoolEntry::footprint).sum();
            assert_eq!(pool.bytes(), held);
        }
        // An empty pool gives index 0, without a draw.
        let mut rng = MutationRng::new(3);
        assert_eq!(Weights::default().choose(&mut rng), 0);
        assert_eq!(rng.next_u64(), MutationRng::new(3).next_u64());
    }

    #[test]
    fn a_weight_rises_with_what_was_found_and_falls_with_every_pick() {
        let of = |energy, selections| {
            let standing = Standing {
                energy,
                selections,
                time: None,
                holds: None,
                retired: false,
            };
            weight(&standing, None, SHORTEST)
        };
        assert_eq!(of(4, 0), 5 * of(0, 0));
        // A 4-energy entry picked 4 times is back at that of a fresh one that
        // showed nothing, and one that was picked more is below it.
        assert_eq!(of(4, 4), of(0, 0));
        assert!(of(0, 0) > of(4, 9));
        // However often it was picked, an entry keeps a chance: a weight of
        // none is for the retired ones.
        assert_eq!(of(0, 100_000_000), 1);
        assert_eq!(of(0, u64::MAX), 1);
        let slow = Standing {
            energy: 0,
            selections: u64::MAX,
            time: None,
            holds: Some(0),
            retired: false,
        };
        assert_eq!(weight(&slow, Some(Duration::MAX), SHORTEST), 1);
    }

    #[test]
    fn an_entry_that_found_much_is_picked_more() {
        let mut pool = Pool::of_seeds(vec![vec![0], vec![1]], ROOMY, Budget::Executions);
        pool.seed_ran(0, 0, None, None);
        pool.seed_ran(1, 100, None, None);
        // The weight falls with every pick, so the picks go by the root of what
        // was found: ten times as many here.
        let counts = picked(&mut pool, 2000);
        assert!(counts[1] > counts[0] * 8, "{counts:?}");
    }

    /// In a run that ends after a time, an entry that takes a hundred times as
    /// long as another that found as much is picked a tenth as often (a weight
    /// falls with every pick, so the picks go by its root). In one that ends
    /// after a number of executions, as often.
    #[test]
    fn a_slow_entry_is_picked_less_in_a_run_that_has_a_time() {
        let shares = |budget| {
            let mut pool = Pool::of_seeds(vec![vec![0], vec![1]], ROOMY, budget);
            pool.seed_ran(0, 9, micros(20), None);
            pool.seed_ran(1, 9, micros(2000), None);
            let counts = picked(&mut pool, 40_000);
            counts[0] as f64 / counts[1] as f64
        };
        let quicker = shares(Budget::Time);
        assert!((8.0..12.5).contains(&quicker), "{quicker}");
        let alike = shares(Budget::Executions);
        assert!((0.95..1.05).contains(&alike), "{alike}");
    }

    /// From a hundred times what the others take on, an entry gets no more of the
    /// run's time: at ten thousand times, a thousandth of the picks, and at a hundred a
    /// tenth.
    #[test]
    fn an_entry_far_slower_than_the_others_gets_no_more_time_for_it() {
        for (slow, picks) in [(micros(2_000), 0.1), (micros(200_000), 0.001)] {
            let mut pool = Pool::of_seeds(vec![vec![0]; 41], ROOMY, Budget::Time);
            for quick in 1..41 {
                pool.seed_ran(quick, 9, micros(20), None);
            }
            pool.seed_ran(0, 9, slow, None);
            // The slow one is one of them.
            assert!(pool.typical_time() < Duration::from_micros(75));
            for quick in 1..41 {
                pool.seed_ran(quick, 9, micros(20), None);
            }
            let counts = picked(&mut pool, 400_000);
            let others = counts[1..].iter().sum::<usize>() as f64 / 40.0;
            let share = counts[0] as f64 / others;
            assert!(
                (picks * 0.6..picks * 1.6).contains(&share),
                "{slow:?}: {share}"
            );
        }
    }

    /// A child that takes a second, of an entry that takes 20 microseconds, counts as
    /// the 50,000 others that had room there. Not where the run ends after a number of
    /// executions, nor for what may be a wait for the CPU.
    #[test]
    fn a_child_that_takes_long_counts_as_those_it_took_the_time_of() {
        let selections = |budget, time| {
            let mut pool = Pool::of_seeds(vec![vec![0], vec![1]], ROOMY, budget);
            pool.seed_ran(0, 9, micros(20), None);
            pool.seed_ran(1, 9, micros(20), None);
            pool.child_took(0, time);
            let counts = picked(&mut pool, 20_000);
            (
                pool.entries[0].standing.selections - counts[0] as u64,
                counts[0],
            )
        };
        let second = Duration::from_secs(1);
        let (counted, picks) = selections(Budget::Time, second);
        assert!(counted == 49_999 && picks < 4_500, "{counted} {picks}");
        let (counted, picks) = selections(Budget::Time, second / 100);
        assert!(counted == 0 && picks > 9_000, "{counted} {picks}");
        let (counted, picks) = selections(Budget::Executions, second);
        assert!(counted == 0 && picks > 9_000, "{counted} {picks}");
    }

    /// What the loop does around a run takes as long as the shortest ones: an
    /// entry of a fraction of a microsecond is not picked ten times as often.
    #[test]
    fn the_quickest_entries_count_alike() {
        let standing = PoolEntry::kept(vec![1], 3, None).standing;
        let of = |time| weight(&standing, Some(time), Duration::from_micros(20));
        assert_eq!(of(Duration::from_nanos(1)), of(SHORTEST));
        assert_eq!(of(SHORTEST) / 2, of(SHORTEST * 2));
    }

    /// Two entries that found as much and are the way to the same edges: the
    /// one that takes longer, or is longer, is picked a third as often (the
    /// root of a tenth). One that is the only way to an edge is not held back
    /// for being slow, beyond what its time costs.
    #[test]
    fn an_entry_that_is_the_cheapest_way_to_no_edge_is_picked_less() {
        let mut pool = Pool::of_seeds(
            vec![vec![0; 100], vec![1; 100], vec![2; 100]],
            ROOMY,
            Budget::Time,
        );
        pool.seed_ran(0, 9, micros(30), Some(&edges(&[1, 2, 3])));
        pool.seed_ran(1, 9, micros(30), Some(&edges(&[1, 2, 3, 4])));
        let even = picked(&mut pool, 30_000);
        assert!(even[1].abs_diff(even[0]) < 600, "each is a way: {even:?}");

        // A shorter one takes 1, 2 and 3, and leaves the way to 4.
        let mut pool = Pool::of_seeds(
            vec![vec![0; 100], vec![1; 100], vec![2; 50]],
            ROOMY,
            Budget::Time,
        );
        pool.seed_ran(0, 9, micros(30), Some(&edges(&[1, 2, 3])));
        pool.seed_ran(1, 9, micros(30), Some(&edges(&[1, 2, 3, 4])));
        pool.seed_ran(2, 9, micros(30), Some(&edges(&[1, 2, 3])));
        let counts = picked(&mut pool, 30_000);
        let less = counts[1] as f64 / counts[0] as f64;
        assert!((2.6..3.8).contains(&less), "{counts:?}");
        assert!(counts[1].abs_diff(counts[2]) < 600, "{counts:?}");

        // So does one that is as long and quicker, when the budget is time.
        for (budget, holds) in [(Budget::Time, 0), (Budget::Executions, 3)] {
            let mut pool = Pool::of_seeds(vec![vec![0; 100], vec![1; 100]], ROOMY, budget);
            pool.seed_ran(0, 9, micros(30), Some(&edges(&[1, 2, 3])));
            pool.seed_ran(1, 9, micros(20), Some(&edges(&[1, 2, 3])));
            assert_eq!(pool[0].standing.holds, Some(holds), "{budget:?}");
        }
    }

    /// The edges an entry was the way to are open again once it is gone, and
    /// go to the next that hits them, whatever that costs.
    #[test]
    fn an_entry_that_goes_leaves_its_edges_to_the_next() {
        let limits = CorpusLimits {
            entries: 2,
            bytes: 1000,
        };
        let mut pool = Pool::of_seeds(vec![vec![0], vec![1]], limits, Budget::Time);
        let mut suggestions = SuggestionBudget::default();
        pool.seed_ran(0, 90, micros(10), Some(&edges(&[1, 2])));
        pool.seed_ran(1, 90, micros(20), Some(&edges(&[2, 3])));
        let holds = |pool: &Pool| pool.iter().map(|e| e.standing.holds).collect::<Vec<_>>();
        assert_eq!(holds(&pool), [Some(2), Some(1)]);

        // As a finding.
        pool.retire(&[0], &mut suggestions);
        assert_eq!(holds(&pool), [Some(0), Some(1)]);
        let slow = PoolEntry::kept(vec![2; 9], 90, micros(5000));
        let kept = pool.keep(slow, Some(&edges(&[1, 2, 3])), &mut suggestions);
        assert_eq!((kept, holds(&pool)), (Some(0), vec![Some(2), Some(1)]));

        // As the entry least worth a place.
        let next = PoolEntry::kept(vec![3; 9], 90, micros(4000));
        let kept = pool.keep(next, Some(&edges(&[2])), &mut suggestions);
        assert_eq!((kept, holds(&pool)), (Some(0), vec![Some(1), Some(1)]));
        assert!(pool.ways[1].is_none());
    }

    /// An entry whose time is not known, such as one that ran in a process
    /// started for it, is taken to be like the others: quick beside quick ones
    /// and slow beside slow ones.
    #[test]
    fn an_entry_of_unknown_time_is_taken_to_be_like_the_others() {
        for time in [10, 100_000] {
            let mut pool = Pool::of_seeds(vec![vec![0]; 40], ROOMY, Budget::Time);
            for index in 0..40 {
                pool.seed_ran(index, 9, micros(time), None);
            }
            let unknown = PoolEntry::kept(vec![1], 9, None);
            pool.keep(unknown, None, &mut SuggestionBudget::default());
            let counts = picked(&mut pool, 41_000);
            assert!((800..1250).contains(&counts[40]), "{time}: {counts:?}");
        }
    }

    /// A pool entry a fresh re-run showed to crash is a finding: it is never
    /// picked to mutate from, however much energy it had and however often the
    /// others were picked, and what its comparisons suggested is let go.
    #[test]
    fn a_retired_entry_is_never_a_base() {
        let seeds = vec![b"crash".to_vec(), b"clean".to_vec(), b"crash".to_vec()];
        for budget in [Budget::Time, Budget::Executions] {
            let mut pool = Pool::of_seeds(seeds.clone(), ROOMY, budget);
            pool.seed_ran(0, 4096, micros(1), None);
            pool.seed_ran(1, 0, Some(Duration::from_secs(10)), None);
            for _ in 0..1000 {
                pool.child_stopped(1);
            }
            let mut suggestions = SuggestionBudget::default();
            let record = cmplog::ring::Record {
                site: 1,
                integer: false,
                constant_a: false,
                constant_b: false,
                a: b"crash",
                b: b"other",
            };
            pool[0].suggested = suggestions.admit(cmplog::Splices::of([record], b"crash", 1));
            assert_eq!(pool[0].suggested.left(), (1, 0));
            pool.retire(b"crash", &mut suggestions);
            assert!(matches!(pool[0].suggested, Suggested::Tried));
            assert_eq!(
                pool.iter().map(PoolEntry::retired).collect::<Vec<_>>(),
                [true, false, true]
            );
            assert_eq!(picked(&mut pool, 500), [0, 500, 0]);
        }
    }

    /// Coverage found once the pool is full is not lost to the run: the entry
    /// least worth picking makes room, one that is retired before any other.
    #[test]
    fn a_full_pool_takes_a_new_entry_in_place_of_the_least_worth_one() {
        let limits = CorpusLimits {
            entries: 3,
            bytes: 100,
        };
        let seeds = vec![vec![b'a'; 10], vec![b'b'; 20], vec![b'c'; 30]];
        let mut pool = Pool::of_seeds(seeds, limits, Budget::Executions);
        pool.seed_ran(0, 40, None, None);
        pool.seed_ran(1, 0, None, None);
        pool.seed_ran(2, 20, None, None);
        let mut suggestions = SuggestionBudget::default();
        let new = |byte, len| PoolEntry::kept(vec![byte; len], 30, None);
        let firsts = |pool: &Pool| pool.iter().map(|entry| entry.bytes[0]).collect::<Vec<_>>();

        assert!(!pool.has_room_for(&new(b'd', 1)));
        assert_eq!(pool.keep(new(b'd', 60), None, &mut suggestions), Some(1));
        assert_eq!((firsts(&pool), pool.bytes()), (b"adc".to_vec(), 100));
        // One that is too long for the place of the least worth one stays out.
        assert_eq!(pool.keep(new(b'e', 31), None, &mut suggestions), None);
        assert_eq!((firsts(&pool), pool.bytes()), (b"adc".to_vec(), 100));
        // A finding goes before an input that can be mutated.
        let finding = pool[0].bytes.clone();
        pool.retire(&finding, &mut suggestions);
        assert_eq!(pool.keep(new(b'f', 5), None, &mut suggestions), Some(0));
        assert_eq!((firsts(&pool), pool.bytes()), (b"fdc".to_vec(), 95));
        assert!(!pool[0].retired());
        // Its weight is its own.
        let counts = picked(&mut pool, 300);
        assert!(counts.iter().all(|count| *count > 50), "{counts:?}");
    }
}
