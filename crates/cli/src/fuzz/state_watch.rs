// SPDX-License-Identifier: Apache-2.0

//! Whether the persistent process still does with an input what a new one does.
//!
//! A target that keeps state from one input to the next may be left by one of
//! them where it does nothing with the others any more: it has shut down, is in
//! its error state, or has no place free in a table. All that follow return
//! early and show nothing new, and until the process ends the run finds nothing,
//! at a great many executions a second.
//!
//! So a few of the inputs that the run has kept, which reach the most together,
//! run again in turn. When one no longer reaches what it did, another process
//! takes over. Where it does better in the new one, the one before was stuck;
//! where it does not, what it reached was owed to something else, and what it
//! reaches in a new process is what is asked of it from then on. One alone could
//! be of a part of the target that goes on, or begin with what resets it.
//!
//! How often is a matter of how long the target goes until it is stuck. With a
//! look for every `g` inputs that takes as long as `c` of them, `c / g` of the
//! run is spent on looks, and of the `t` inputs until it is stuck, some `g / 2`
//! more come after them and are for nothing. Together that is the least at
//! `g = √(2ct)`, where as much is lost to the looks as to the wait for them.
//!
//! And a target may come back by itself: some input switches the mode off that
//! another one had switched on. While another process takes over, the one there
//! is would run some hundreds of inputs. So where the target is back sooner than
//! that, as far as is known, it has as long to do so, with more of these looks on
//! the way, and where it is not, there is only one.

use super::calibration::StuckProcesses;
use super::{CoverageTracker, ForkOutcome, ForkServer};
use std::time::{Duration, Instant};

/// How many inputs run again in turn.
const REFERENCES: usize = 4;
/// How many times as long as the others they may take.
const MOST_TIME: u32 = 4;
/// How many inputs a target is taken to run until it is stuck, before that is
/// known.
const UNTIL_STUCK: usize = 4096;
/// The fewest inputs between two looks.
const LEAST_GAP: usize = 8;
/// How many inputs run in the time that another process takes to be there: a fork,
/// and one that is a start of the harness.
const FORK_TAKES: usize = 256;
const START_TAKES: usize = 4096;

/// An input that runs again.
struct Reference {
    input: Vec<u8>,
    /// The edges it hits.
    edges: Vec<u32>,
    time: Option<Duration>,
}

impl Reference {
    /// How many of its edges are among those that a run of it `hit` now, a byte
    /// for each edge.
    fn reached_again(&self, hit: &[u8]) -> usize {
        let hits = |edge: &&u32| hit.get(**edge as usize).is_some_and(|hits| *hits != 0);
        self.edges.iter().filter(hits).count()
    }

    /// Whether so many are as good as all of them: a target may do a little less
    /// with an input that it has seen before.
    fn is_enough(&self, reached: usize) -> bool {
        reached * 4 >= self.edges.len() * 3
    }

    /// Run it in `server`'s process: the edges it hit, or `None` if it ended the
    /// process.
    fn run(&self, cov: &mut CoverageTracker, server: &mut ForkServer) -> Option<Vec<u8>> {
        cov.begin_rerun();
        let ran = matches!(server.run_one(&self.input), ForkOutcome::Ran(_));
        let hit = if ran {
            cov.end_rerun()
        } else {
            cov.discard_run();
            None
        };
        cov.end_recheck();
        hit
    }
}

/// The edges that a run hit, which has a byte for each.
fn edges_of(hit: &[u8]) -> Vec<u32> {
    const BLOCK: usize = 64;
    let mut edges = Vec::new();
    for (block, hits) in hit.chunks(BLOCK).enumerate() {
        if hits.iter().fold(0, |any, hits| any | hits) == 0 {
            continue;
        }
        let hit = hits.iter().enumerate().filter(|(_, hits)| **hits != 0);
        edges.extend(hit.map(|(at, _)| (block * BLOCK + at) as u32));
    }
    edges
}

/// Those that run again: the one that reaches the most, then the one that adds
/// the most to it, and so on.
#[derive(Default)]
struct References {
    chosen: Vec<Reference>,
    /// How many edges each adds to those before it.
    adds: Vec<usize>,
    /// By edge, which of them reaches it first.
    first: Vec<Option<u8>>,
}

impl References {
    /// Take `one` in if it adds more than one of them does.
    fn consider(&mut self, one: Reference) {
        // How many of its edges each of them reaches first, and then those that
        // none does.
        let mut reached = [0; REFERENCES + 1];
        for edge in &one.edges {
            reached[self.first(*edge).unwrap_or(REFERENCES)] += 1;
        }
        let adds_more = |place: usize| {
            let adds: usize = reached[place..].iter().sum();
            adds > self.adds.get(place).copied().unwrap_or(0)
        };
        if (0..REFERENCES).any(adds_more) {
            let mut all = std::mem::take(&mut self.chosen);
            all.push(one);
            self.choose_from(all);
        }
    }

    fn first(&self, edge: u32) -> Option<usize> {
        self.first.get(edge as usize)?.map(usize::from)
    }

    fn choose_from(&mut self, mut all: Vec<Reference>) {
        *self = Self::default();
        while self.chosen.len() < REFERENCES {
            let adds = |one: &Reference| {
                let new = one.edges.iter().filter(|edge| self.first(**edge).is_none());
                new.count()
            };
            // The first of those that add as much.
            let most = all.iter().map(adds).enumerate().rev();
            let Some((at, adds)) = most.max_by_key(|(_, adds)| *adds).filter(|most| most.1 > 0)
            else {
                return;
            };
            let one = all.remove(at);
            for edge in &one.edges {
                let edge = *edge as usize;
                if self.first.len() <= edge {
                    self.first.resize(edge + 1, None);
                }
                self.first[edge].get_or_insert(self.chosen.len() as u8);
            }
            self.adds.push(adds);
            self.chosen.push(one);
        }
    }

    fn remove(&mut self, at: usize) -> Reference {
        let mut all = std::mem::take(&mut self.chosen);
        let one = all.remove(at);
        self.choose_from(all);
        one
    }
}

/// See the module.
pub(super) struct StateWatch {
    references: References,
    /// Which of them runs at the next look.
    turn: usize,
    /// How many inputs the target runs until it is stuck, as far as is known: as
    /// many as it ran since it was the last time, if those are more.
    until_stuck: usize,
    /// How many executions the run had done when it was stuck last.
    stuck_at: usize,
    /// As how many inputs a look takes as long, in a run whose budget is time.
    look_takes: usize,
    looked_for: Duration,
    /// How many inputs ran in processes that did something else than before, and
    /// how often one of those came back. How long that takes is the one over the
    /// other, whatever the wait that was cut short.
    astray: usize,
    came_back: usize,
    /// How many inputs run in the time that another process takes.
    renewal: usize,
    /// The process it was about last ([`ForkServer::serial`]).
    process: Option<u64>,
    /// How many executions the run had done at the last look.
    looked_at: usize,
    /// How many looks in a row the process has not passed until now, and when the
    /// first of them was.
    failed: u32,
    failed_at: usize,
    /// How many of the edges were still reached at the last of those.
    reached: usize,
    seen: Seen,
}

/// What a run's [`StateWatch`] did.
#[derive(Debug, Default)]
pub(super) struct Seen {
    /// How often an input ran again.
    pub(super) looks: usize,
    /// How many times another process took over.
    pub(super) renewed: usize,
    /// Those that were stuck, if any was.
    pub(super) stuck: Option<StuckProcesses>,
}

impl StateWatch {
    pub(super) fn new() -> Self {
        Self {
            references: References::default(),
            turn: 0,
            until_stuck: UNTIL_STUCK,
            stuck_at: 0,
            look_takes: 1,
            looked_for: Duration::ZERO,
            // As if it had come back once, in just that time, until more is known.
            astray: 0,
            came_back: 1,
            renewal: 0,
            process: None,
            looked_at: 0,
            failed: 0,
            failed_at: 0,
            reached: 0,
            seen: Seen::default(),
        }
    }

    pub(super) fn seen(self) -> Seen {
        self.seen
    }

    /// The run keeps `input`, which takes `time` and `hit` the same edges each time
    /// it ran, or has it among those it started from. The others take a `typical`
    /// time.
    pub(super) fn kept(
        &mut self,
        input: &[u8],
        hit: &[u8],
        time: Option<Duration>,
        typical: Duration,
    ) {
        // Not where the target may be somewhere else than a new process is.
        if self.failed > 0 {
            return;
        }
        let quick = |time: Option<Duration>| time.is_none_or(|time| time <= typical * MOST_TIME);
        if let Some(slow) = self
            .references
            .chosen
            .iter()
            .position(|one| !quick(one.time))
        {
            self.references.remove(slow);
        }
        if quick(time) || self.references.chosen.is_empty() {
            self.references.consider(Reference {
                input: input.to_vec(),
                edges: edges_of(hit),
                time,
            });
        }
    }

    /// Have another process take over from the one of the fork `server` if that
    /// is stuck, `executions` into the run, if it has grown, or if it has had its
    /// time, in a run whose budget is time and which began at `timed`. `restart`
    /// gives the server one that has run nothing. Whether the target did anything
    /// for it.
    pub(super) fn look_after(
        &mut self,
        cov: &mut CoverageTracker,
        server: &mut Option<ForkServer>,
        executions: usize,
        timed: Option<Instant>,
        restart: impl Fn(Option<ForkServer>) -> Option<ForkServer>,
    ) -> bool {
        let Some(running) = server.as_mut() else {
            return false;
        };
        self.is_about(running.serial(), running.forks(), executions);
        let looks = self.left(executions) == 0;
        let stuck = looks && {
            let began = Instant::now();
            let stuck = self.is_stuck(cov, running, executions);
            if let Some(start) = timed {
                self.looked_for += began.elapsed();
                self.look_takes = takes(self.looked_for, self.seen.looks, start, executions);
            }
            stuck
        };
        let had_its_time = timed.is_some() && running.has_had_its_time();
        if !(running.has_grown() || had_its_time || stuck) {
            return looks;
        }
        self.seen.renewed += 1;
        *server = restart(server.take());
        if let (true, Some(running)) = (stuck, server.as_mut()) {
            if !self.begin_anew(cov, running, executions) {
                *server = restart(server.take());
            }
        }
        // Not from the next call on: how many inputs run until then depends on the time
        // they take, and a run of so many of them is to do the same each time.
        if let Some(running) = server.as_ref() {
            self.is_about(running.serial(), running.forks(), executions);
        }
        true
    }

    /// The run's process is number `process`, `executions` into the run, and the
    /// next one is a fork or not. One that took over since the last time is where
    /// a new one is.
    fn is_about(&mut self, process: u64, forks: bool, executions: usize) {
        if self.process.replace(process) != Some(process) {
            self.looked_at = executions;
            self.failed = 0;
        }
        let renewal = if forks { FORK_TAKES } else { START_TAKES };
        self.astray += renewal - self.renewal.min(renewal);
        self.renewal = renewal;
    }

    /// How many inputs run between two looks at a process that passed the last.
    fn gap(&self) -> usize {
        let least = self.until_stuck.saturating_mul(2 * self.look_takes).isqrt();
        least.max(LEAST_GAP)
    }

    /// How many more inputs run before the next look, `executions` into the run.
    pub(super) fn left(&self, executions: usize) -> usize {
        if self.references.chosen.is_empty() {
            return usize::MAX;
        }
        let gap = match self.failed {
            0 => self.gap(),
            failed => LEAST_GAP << (failed - 1),
        };
        (self.looked_at + gap).saturating_sub(executions)
    }

    /// Look whether the process of `server` does as before. If not, and it has had
    /// the time to come back, another has to take its place, and
    /// [`Self::begin_anew`] is to see that one before it runs anything.
    fn is_stuck(
        &mut self,
        cov: &mut CoverageTracker,
        server: &mut ForkServer,
        executions: usize,
    ) -> bool {
        self.turn %= self.references.chosen.len();
        let reference = &self.references.chosen[self.turn];
        // Twice, for one that does something else now and then, and for a target
        // that takes the first as the rest of what came before.
        for _ in 0..2 {
            self.seen.looks += 1;
            let hit = reference.run(cov, server);
            self.reached = hit.as_deref().map_or(0, |hit| reference.reached_again(hit));
            if hit.is_none() {
                self.failed(executions);
                return true;
            }
            if reference.is_enough(self.reached) {
                self.passed(executions);
                return false;
            }
        }
        self.failed(executions)
    }

    /// The target is not stuck, after all the inputs until now.
    fn passed(&mut self, executions: usize) {
        if std::mem::take(&mut self.failed) > 0 {
            self.astray += executions - self.failed_at;
            self.came_back += 1;
        }
        self.looked_at = executions;
        self.turn += 1;
        self.until_stuck = self.until_stuck.max(executions - self.stuck_at);
    }

    /// It does something else now: whether to have another process.
    fn failed(&mut self, executions: usize) -> bool {
        if self.failed == 0 {
            self.failed_at = executions;
        }
        self.failed += 1;
        self.looked_at = executions;
        let waited = executions - self.failed_at;
        let comes_back = self.astray / self.came_back <= self.renewal;
        let enough = if comes_back {
            // With the next look, which is twice as far off as the last one was.
            waited + (LEAST_GAP << (self.failed - 1)) > self.renewal
        } else {
            waited >= LEAST_GAP
        };
        if enough {
            self.astray += waited;
        }
        enough
    }

    /// The process of `server` took over from one that did not pass, `executions`
    /// into the run. What the input reaches in it is asked of it from now on. False
    /// if that ends it.
    fn begin_anew(
        &mut self,
        cov: &mut CoverageTracker,
        server: &mut ForkServer,
        executions: usize,
    ) -> bool {
        let reference = self.references.remove(self.turn);
        // What the target does once in a process's life is in the first run.
        let mut hit = None;
        for _ in 0..2 {
            self.seen.looks += 1;
            hit = reference.run(cov, server);
            if hit.is_none() {
                return false;
            }
        }
        self.came_to(reference, &hit.unwrap_or_default(), executions);
        true
    }

    /// The input of `reference` `hit` these edges in a new process.
    fn came_to(&mut self, reference: Reference, hit: &[u8], executions: usize) {
        if reference.is_enough(reference.reached_again(hit)) {
            // It was the process that was stuck, somewhere since the look before.
            let ran = (self.failed_at - self.stuck_at).saturating_sub(self.gap() / 2);
            self.until_stuck = (self.until_stuck.saturating_mul(3) + ran) / 4;
            self.stuck_at = executions;
            self.seen.stuck = Some(StuckProcesses {
                processes: self.seen.stuck.as_ref().map_or(0, |all| all.processes) + 1,
                edges_reached: self.reached,
                edges: reference.edges.len(),
            });
        }
        self.references.consider(Reference {
            edges: edges_of(hit),
            ..reference
        });
    }
}

/// As how many of a run's `executions` since `start` one of its `looks` takes,
/// which have taken `looked_for`.
fn takes(looked_for: Duration, looks: usize, start: Instant, executions: usize) -> usize {
    let each = looked_for.as_secs_f64() / looks.max(1) as f64;
    let input = start.elapsed().as_secs_f64() / executions.max(1) as f64;
    ((each / input).round() as usize).clamp(1, 1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::Range;

    const TYPICAL: Duration = Duration::from_micros(10);

    fn map(hit: Range<usize>) -> Vec<u8> {
        (0..200).map(|edge| u8::from(hit.contains(&edge))).collect()
    }

    fn reference(name: &str, hit: Range<usize>) -> Reference {
        Reference {
            input: name.into(),
            edges: edges_of(&map(hit)),
            time: None,
        }
    }

    fn watch_with(hit: Range<usize>) -> StateWatch {
        let mut watch = StateWatch::new();
        watch.kept(b"one", &map(hit), Some(TYPICAL), TYPICAL);
        watch
    }

    fn names(references: &References) -> Vec<String> {
        let name = |one: &Reference| String::from_utf8(one.input.clone()).unwrap();
        references.chosen.iter().map(name).collect()
    }

    #[test]
    fn the_edges_of_a_run_are_those_it_hit() {
        let mut hit = vec![0u8; 300];
        for edge in [0, 63, 64, 199, 299] {
            hit[edge] = 3;
        }
        assert_eq!(edges_of(&hit), [0, 63, 64, 199, 299]);
        assert!(edges_of(&[]).is_empty());
    }

    #[test]
    fn those_that_reach_the_most_together_run_again() {
        let mut few = References::default();
        few.consider(reference("nothing", 0..0));
        assert!(few.chosen.is_empty());
        few.consider(reference("a", 0..20));
        few.consider(reference("within a", 2..18));
        assert_eq!(names(&few), ["a"]);
        few.consider(reference("beside a", 50..55));
        few.consider(reference("most", 10..50));
        assert_eq!(names(&few), ["most", "a", "beside a"]);
        assert_eq!(few.adds, [40, 10, 5]);
        few.consider(reference("one more", 60..62));
        few.consider(reference("as many", 70..72));
        assert_eq!(names(&few), ["most", "a", "beside a", "one more"]);
        few.consider(reference("more", 100..103));
        assert_eq!(names(&few), ["most", "a", "beside a", "more"]);
        // What one of them reaches counts for the others once it has gone.
        few.consider(reference("nearly most", 11..50));
        assert_eq!(names(&few), ["most", "a", "beside a", "more"]);
        assert_eq!(few.remove(0).input, b"most");
        assert_eq!(names(&few), ["a", "beside a", "more"]);
        assert_eq!(few.adds, [20, 5, 3]);
        few.consider(reference("nearly most", 11..50));
        assert_eq!(names(&few), ["nearly most", "a", "beside a", "more"]);
    }

    #[test]
    fn they_take_no_longer_than_most() {
        let mut watch = watch_with(0..12);
        assert_eq!(StateWatch::new().left(1_000_000), usize::MAX);
        watch.kept(b"slow", &map(0..40), Some(TYPICAL * 5), TYPICAL);
        assert_eq!(names(&watch.references), ["one"]);
        watch.kept(b"less slow", &map(0..30), Some(TYPICAL * 4), TYPICAL);
        assert_eq!(names(&watch.references), ["less slow"]);
        // And has its turns no more once the others are quick.
        watch.kept(b"quick", &map(0..5), Some(TYPICAL / 10), TYPICAL / 10);
        assert_eq!(names(&watch.references), ["quick"]);
        // Nor is one taken in while the target is somewhere else.
        watch.is_about(1, true, 0);
        assert!(!watch.failed(100));
        watch.kept(b"odd", &map(100..190), None, TYPICAL);
        assert_eq!(names(&watch.references), ["quick"]);
    }

    /// As much is lost to the inputs that run in a stuck process as to finding out:
    /// with the time until it is stuck known, no other gap does better.
    #[test]
    fn they_run_as_often_as_costs_the_least() {
        let mut watch = watch_with(0..9);
        for (until_stuck, takes) in [(40, 1), (1_000, 1), (100_000, 7), (10_000_000, 30)] {
            (watch.until_stuck, watch.look_takes) = (until_stuck, takes);
            let lost =
                |gap: usize| takes as f64 / gap as f64 + gap as f64 / (2 * until_stuck) as f64;
            let gap = watch.gap();
            assert!(lost(gap) <= lost(gap * 5 / 4), "{until_stuck}: {gap}");
            assert!(lost(gap) <= lost(gap * 4 / 5), "{until_stuck}: {gap}");
        }
        watch.until_stuck = 0;
        assert_eq!(watch.gap(), LEAST_GAP);

        let start = Instant::now() - Duration::from_secs(1);
        assert_eq!(takes(Duration::from_millis(5), 10, start, 10_000), 5);
        assert_eq!(takes(Duration::ZERO, 0, start, 0), 1);
    }

    #[test]
    fn a_target_that_goes_on_is_looked_at_less_and_less() {
        let mut watch = watch_with(0..9);
        watch.is_about(6, true, 0);
        let first = watch.left(0);
        assert_eq!(first, watch.gap());
        assert_eq!(watch.left(first - 1), 1);
        assert_eq!(watch.left(first + 5), 0);
        watch.passed(1_000_000);
        let gap = watch.gap();
        assert!(gap > 10 * first);
        assert_eq!(watch.left(1_000_000), gap);
        // Another process is as likely to go on, and there is no hurry to look.
        watch.is_about(7, true, 1_500_000);
        assert_eq!(watch.left(1_500_000), gap);
        watch.passed(4_000_000);
        assert_eq!(watch.gap(), 2 * gap);
    }

    /// Look at the process of `watch`, which is due, as one that is stuck: how many
    /// executions into the run it is given up.
    fn given_up_at(watch: &mut StateWatch, mut executions: usize) -> usize {
        loop {
            executions += watch.left(executions);
            watch.reached = 3;
            if watch.failed(executions) {
                return executions;
            }
        }
    }

    #[test]
    fn one_that_was_stuck_is_looked_at_more_often() {
        let mut watch = watch_with(0..20);
        let first = watch.gap();
        let mut executions = 0;
        let mut waited = Vec::new();
        for process in 0..40 {
            watch.is_about(process, true, executions);
            // It is stuck after 200 inputs.
            let due = (executions + 200).max(executions + watch.left(executions));
            executions = given_up_at(&mut watch, due);
            waited.push(executions - due);
            let reference = watch.references.remove(0);
            watch.came_to(reference, &map(0..19), executions);
            assert_eq!(watch.seen.stuck.as_ref().unwrap().edges_reached, 3);
        }
        assert_eq!(watch.seen.stuck.as_ref().unwrap().processes, 40);
        assert!(watch.gap() < first);
        assert!((16..=22).contains(&watch.gap()), "{}", watch.gap());
        // As many inputs as run while another one is forked, and then no more than
        // tell whether it comes back.
        assert_eq!(waited[..3], [248, 8, 8]);
        assert_eq!(waited[39], 8);
    }

    /// What a run of `INPUTS` loses of a target that is somewhere else after an
    /// input, one in `leaves`, and back after another, one in `back`: how many
    /// inputs run while it is elsewhere, and how many processes take over.
    fn run_of_target(leaves: u64, back: u64, forks: bool) -> (usize, usize) {
        let mut rng = fuzz_engine_builtin::MutationRng::new(7);
        let mut watch = watch_with(0..20);
        let (mut process, mut is_away) = (0, false);
        let mut away = 0;
        watch.is_about(process, forks, 0);
        for executions in 1..INPUTS {
            away += usize::from(is_away);
            let one_in = if is_away { back } else { leaves };
            is_away ^= rng.next_u64().is_multiple_of(one_in);
            if watch.left(executions) > 0 {
                continue;
            }
            if !is_away {
                watch.passed(executions);
            } else if watch.failed(executions) {
                let reference = watch.references.remove(0);
                watch.came_to(reference, &map(0..20), executions);
                (process, is_away) = (process + 1, false);
                watch.is_about(process, forks, executions);
            }
        }
        (away, process as usize)
    }

    const INPUTS: usize = 400_000;

    /// A target that comes back sooner than another process is there keeps its own,
    /// but for some of the times that no look sees it back. One that took over each
    /// time would take the run ten times as long.
    #[test]
    fn one_that_comes_back_soon_has_the_time_to() {
        for back in [2, 8, 64] {
            for (forks, takes) in [(true, FORK_TAKES), (false, START_TAKES)] {
                let (_, processes) = run_of_target(back, back, forks);
                assert!(processes * takes < INPUTS / 6, "{back}: {processes}");
            }
        }
        // While one is started, thousands of inputs run.
        let (_, processes) = run_of_target(1_000, 1_000, false);
        assert!(processes * START_TAKES < INPUTS / 6, "{processes}");
    }

    /// One that does not is another process soon after.
    #[test]
    fn one_that_stays_where_it_is_does_not() {
        let (away, processes) = run_of_target(500, 100_000, true);
        assert!(processes > INPUTS / 600, "{processes}");
        assert!(away < INPUTS / 10, "{away}");
        let mut started = watch_with(0..20);
        started.is_about(1, false, 0);
        let from = started.left(0);
        assert_eq!(given_up_at(&mut started, from) - from, 4088);
    }

    /// What it reached with the state that others had left is not asked of it
    /// again.
    #[test]
    fn one_that_does_no_better_in_a_new_process_was_not_stuck() {
        let mut watch = watch_with(0..20);
        watch.is_about(1, true, 0);
        let gap = watch.gap();
        given_up_at(&mut watch, 500);
        let reference = watch.references.remove(0);
        watch.came_to(reference, &map(0..6), 800);
        assert!(watch.seen.stuck.is_none());
        assert_eq!(watch.gap(), gap);
        let reference = watch.references.remove(0);
        assert_eq!(reference.edges.len(), 6);
        assert!(reference.is_enough(5) && !reference.is_enough(4));
        // Nor is anything asked of one that shows nothing now.
        watch.came_to(reference, &map(0..0), 900);
        assert_eq!(watch.left(5_000), usize::MAX);
    }

    #[test]
    fn a_little_less_is_enough() {
        let one = reference("one", 0..20);
        assert_eq!(one.reached_again(&map(5..40)), 15);
        assert!(one.is_enough(15));
        assert!(!one.is_enough(14));
        assert_eq!(one.reached_again(&[1; 3]), 3);
    }
}
