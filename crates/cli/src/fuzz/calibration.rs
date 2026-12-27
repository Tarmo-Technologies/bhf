// SPDX-License-Identifier: Apache-2.0

//! Stability calibration of the persistent engine's new corpus entries (#232),
//! as AFL++ calibrates its queue: one process runs input after input, so a
//! target that keeps state from one execution to the next hits edges that
//! depend on what ran before rather than on the input.
//!
//! An input about to be kept runs again. A second run that hits the same edges
//! settles it; one that does not is followed by more, to learn which edges
//! vary. What the input showed that was new has to be there every time: an
//! input whose news were a matter of what ran before it is left out.
//!
//! What a process does once in its life, such as setting up a table, is no
//! instability: the run that does it differs from all that follow, and those
//! agree. When they agree on an edge that was new as well, the input took the target
//! from one state to the next, as one that logs in does, and does something else in
//! that. It is kept: nothing else gets the target there.

use super::comparisons::CmpShmReader;
use super::{CoverageTracker, ForkOutcome, ForkServer};
use cmplog::Splices;
use serde::Serialize;
use std::time::{Duration, Instant};

/// The most times an input is re-run, when its runs do not agree.
const MAX_RERUNS: usize = 4;
/// How many re-runs in a row that hit the same edges settle it when the first
/// run hit others.
const SETTLED_RERUNS: usize = 3;

/// Below this stability the run says the harness carries state between
/// executions (AFL++ colours its stability figure at the same mark).
const STABILITY_HINT_PCT: f64 = 90.0;

/// What re-running an input that showed something new came to.
pub(super) struct Rechecked {
    /// Something new it showed was there in every run, or it [`Self::moved_on`].
    pub(super) holds: bool,
    /// Nothing of that was, and the re-runs all did one other thing, which was new
    /// too: the input changes the state of the target.
    pub(super) moved_on: bool,
    /// The replacements its comparisons suggest, when a re-run recorded them.
    pub(super) suggested: Option<Splices>,
    /// The harness died or hung on a re-run: it has to be started again.
    pub(super) stopped: bool,
    /// The shortest of the re-runs.
    pub(super) time: Option<Duration>,
    /// The edges its last run hit, as [`CoverageTracker::edges_of_run`] gives
    /// them: without those of what the process did once, in the first of them. Of
    /// an input that [`Self::moved_on`], those of the first, which are the way there.
    pub(super) edges: Option<Vec<u8>>,
    /// Those are the edges it hits each time.
    pub(super) settled: bool,
}

/// Re-run `input`, which `cov` has just credited with something new and which
/// hit the edges in `first` ([`CoverageTracker::edges_of_run`]). Its
/// comparisons are recorded on the way when `ring` is given, `seed` ordering
/// what they suggest.
///
/// What the re-runs reach counts as seen, and is no input's: an edge that
/// depends on what ran before is not new coverage later.
pub(super) fn recheck(
    cov: &mut CoverageTracker,
    fork: &mut ForkServer,
    input: &[u8],
    first: Option<Vec<u8>>,
    ring: Option<&CmpShmReader>,
    seed: u64,
    calibration: &mut Calibration,
) -> Rechecked {
    let mut runs: Vec<Vec<u8>> = first.into_iter().collect();
    let mut suggested = None;
    let mut stopped = false;
    let mut time: Option<Duration> = None;
    for rerun in 0..MAX_RERUNS {
        cov.begin_rerun();
        let ring = ring.filter(|_| rerun == 0);
        if let Some(ring) = ring {
            ring.arm();
        }
        let began = Instant::now();
        let outcome = fork.run_one(input);
        let took = began.elapsed();
        if let Some(ring) = ring {
            suggested = Some(ring.splices(input, seed));
            ring.disarm();
        }
        if !matches!(outcome, ForkOutcome::Ran(_)) {
            // What it reached until then is not known, for a later input to be kept for.
            cov.discard_run();
            stopped = true;
            break;
        }
        time = Some(time.map_or(took, |least| least.min(took)));
        let Some(edges) = cov.end_rerun() else {
            break;
        };
        runs.push(edges);
        if settled(&runs) {
            break;
        }
    }
    let showed = cov.end_recheck();
    let settled = settled(&runs);
    let moved_on = !showed.the_same && showed.more && settled;
    let holds = showed.the_same || moved_on;
    calibration.observe(&runs, holds);
    Rechecked {
        holds,
        moved_on,
        suggested,
        stopped,
        time,
        edges: match moved_on {
            true => runs.into_iter().next(),
            false => runs.pop(),
        },
        settled,
    }
}

/// Whether an input's `runs`, the one that showed something new and then the
/// re-runs, have told which edges it hits.
fn settled(runs: &[Vec<u8>]) -> bool {
    match runs {
        [] | [_] => false,
        [first, again] => same_edges(first, again),
        [_, reruns @ ..] => reruns.len() >= SETTLED_RERUNS && agree(reruns),
    }
}

/// Whether all of `runs` hit the same edges.
fn agree(runs: &[Vec<u8>]) -> bool {
    runs.windows(2).all(|pair| same_edges(&pair[0], &pair[1]))
}

/// Whether two runs hit the same edges, however often each.
fn same_edges(a: &[u8], b: &[u8]) -> bool {
    let (long, short) = if a.len() < b.len() { (b, a) } else { (a, b) };
    let (head, tail) = long.split_at(short.len());
    let hit_alike = |(a, b): (&u8, &u8)| (*a != 0) == (*b != 0);
    tail.iter().all(|hits| *hits == 0) && (head == short || head.iter().zip(short).all(hit_alike))
}

/// The run's stability calibration.
#[derive(Debug, Default)]
pub(super) struct Calibration {
    /// By edge, whether a calibrated input's run hit it.
    observed: Vec<bool>,
    /// By edge, whether one run of an input hit it and another run did not,
    /// where the re-runs did not all agree.
    variable: Vec<bool>,
    entries: usize,
    reruns: usize,
    dropped: usize,
}

impl Calibration {
    /// Fold in what one input's `runs` hit, a byte for each edge in each: the
    /// run that showed something new first, then the re-runs. `holds` is
    /// whether all of them showed some of it.
    fn observe(&mut self, runs: &[Vec<u8>], holds: bool) {
        self.entries += 1;
        self.reruns += runs.len().saturating_sub(1);
        if !holds {
            self.dropped += 1;
        }
        let edges = runs.iter().map(Vec::len).max().unwrap_or(0);
        if self.observed.len() < edges {
            self.observed.resize(edges, false);
            self.variable.resize(edges, false);
        }
        let Some((first, rest)) = runs.split_first() else {
            return;
        };
        for (seen, hit) in self.observed.iter_mut().zip(first) {
            *seen |= *hit != 0;
        }
        let steady = agree(rest);
        for run in rest {
            // A run's map is cut where the driver's edges end, and is clear
            // from there on.
            let at = |run: &[u8], edge: usize| run.get(edge).is_some_and(|hit| *hit != 0);
            for edge in 0..first.len().max(run.len()) {
                let hit = at(run, edge);
                self.observed[edge] |= hit;
                self.variable[edge] |= !steady && hit != at(first, edge);
            }
        }
    }

    /// The input that was just calibrated is kept all the same: it showed
    /// something new that its re-runs do not tell about.
    pub(super) fn kept_all_the_same(&mut self) {
        self.dropped = self.dropped.saturating_sub(1);
    }

    /// The share of observed edges no run varied on, in percent; `None`
    /// before any entry was calibrated.
    pub(super) fn stability_pct(&self) -> Option<f64> {
        if self.entries == 0 {
            return None;
        }
        let observed = count(&self.observed);
        if observed == 0 {
            return Some(100.0);
        }
        let steady = observed - count(&self.variable);
        Some((steady as f64 * 1000.0 / observed as f64).round() / 10.0)
    }

    /// How often an input ran again.
    pub(super) fn reruns(&self) -> usize {
        self.reruns
    }

    /// All that a run knows of the state its target keeps, with the processes that
    /// were `stuck`.
    pub(super) fn summary(&self, stuck: Option<StuckProcesses>) -> Option<StabilitySummary> {
        Some(StabilitySummary {
            stability_pct: self.stability_pct()?,
            calibrated_entries: self.entries,
            reruns_per_entry: (self.reruns as f64 * 100.0 / self.entries as f64).round() / 100.0,
            observed_edges: count(&self.observed),
            variable_edges: count(&self.variable),
            unstable_entries_dropped: self.dropped,
            stuck,
        })
    }
}

fn count(edges: &[bool]) -> usize {
    edges.iter().filter(|edge| **edge).count()
}

/// The run's stability calibration (#232).
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub(crate) struct StabilitySummary {
    /// The share of the edges calibration runs hit that every run of the
    /// same input hit, in percent: 100 for a target whose coverage depends
    /// on its input alone.
    pub(crate) stability_pct: f64,
    /// New corpus entries that were re-run.
    pub(crate) calibrated_entries: usize,
    /// The re-runs of each, on average: one where the runs agree.
    pub(crate) reruns_per_entry: f64,
    pub(crate) observed_edges: usize,
    /// Edges one run of an input hit and another run of it did not. Those of
    /// something the process did once, in the first of them, are not counted.
    pub(crate) variable_edges: usize,
    /// Entries left out of the corpus because nothing new they showed was
    /// there in every run.
    pub(crate) unstable_entries_dropped: usize,
    /// Absent where none was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stuck: Option<StuckProcesses>,
}

/// The processes that an input left where they did no longer what a new one does
/// ([`super::state_watch`]), each of which another took over from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub(crate) struct StuckProcesses {
    pub(crate) processes: usize,
    /// How many of the edges that one input hits in a new process the last of
    /// them still reached with it, and how many those are.
    pub(crate) edges_reached: usize,
    pub(crate) edges: usize,
}

impl StuckProcesses {
    /// Those of several workers, with what the last of one of them did.
    pub(super) fn of_all<'a>(workers: impl Iterator<Item = &'a Self>) -> Option<Self> {
        workers.cloned().reduce(|all, one| Self {
            processes: all.processes + one.processes,
            ..all
        })
    }
}

impl StabilitySummary {
    /// What to know of a target that keeps state, and what to do.
    pub(super) fn hints(&self) -> impl Iterator<Item = String> {
        self.unstable_hint().into_iter().chain(self.stuck_hint())
    }

    fn stuck_hint(&self) -> Option<String> {
        let stuck = self.stuck.as_ref()?;
        let times = match stuck.processes {
            1 => "once".to_owned(),
            n => format!("{n} times"),
        };
        Some(format!(
            "bhf fuzz: {times}, the harness's process had to be replaced: it reached {} of the {} \
             edges that the same input hits in a new one. An input before that had left the target \
             in a state that it did not come out of, such as an error or a shutdown, and those that \
             ran after it showed nothing. Reset the target's state at the start of each call to \
             have all of them count.",
            stuck.edges_reached, stuck.edges,
        ))
    }

    /// What a stability below [`STABILITY_HINT_PCT`] means.
    fn unstable_hint(&self) -> Option<String> {
        (self.stability_pct < STABILITY_HINT_PCT).then(|| {
            format!(
                "bhf fuzz: stability {:.1}%: {} of the {} edges calibration saw differ between \
                 runs of the same input, so the harness keeps state from one execution to the \
                 next and coverage follows what ran before. {} new corpus entr{} whose only new \
                 coverage was such edges {} left out. Run with --no-fork-server to give each \
                 input a fresh process, or reset the target's state at the start of each call.",
                self.stability_pct,
                self.variable_edges,
                self.observed_edges,
                self.unstable_entries_dropped,
                if self.unstable_entries_dropped == 1 {
                    "y"
                } else {
                    "ies"
                },
                if self.unstable_entries_dropped == 1 {
                    "was"
                } else {
                    "were"
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{same_edges, settled, Calibration, StuckProcesses, MAX_RERUNS};

    /// The map of a run that hit `edges`, cut where the last of them is.
    fn run(edges: &[usize]) -> Vec<u8> {
        let mut map = vec![0; edges.iter().max().map_or(0, |last| last + 1)];
        for edge in edges {
            map[*edge] = 1;
        }
        map
    }

    /// A target whose coverage follows its input alone: stability is 100%,
    /// with no hint, however often an edge is hit.
    #[test]
    fn a_deterministic_target_is_fully_stable() {
        let mut calibration = Calibration::default();
        assert_eq!(calibration.stability_pct(), None);
        assert!(calibration.summary(None).is_none());
        for edges in [&[1, 2, 3][..], &[1, 2, 4, 5]] {
            let mut again = run(edges);
            again[1] = 9;
            calibration.observe(&[run(edges), again], true);
        }
        let summary = calibration.summary(None).unwrap();
        assert_eq!(summary.stability_pct, 100.0);
        assert_eq!((summary.observed_edges, summary.variable_edges), (5, 0));
        assert_eq!(summary.calibrated_entries, 2);
        assert_eq!(summary.reruns_per_entry, 1.0);
        assert_eq!(summary.unstable_entries_dropped, 0);
        assert_eq!(summary.hints().count(), 0);
    }

    /// A static counter picks the edge: the edges that differ between the runs
    /// of an input are variable, and what was left out for it is counted.
    #[test]
    fn edges_that_vary_between_runs_of_an_input_lower_stability() {
        let mut calibration = Calibration::default();
        let runs = |cases: std::ops::Range<usize>, more: &[usize]| -> Vec<Vec<u8>> {
            cases
                .map(|case| run(&[&[1, 2, 3, 100 + case], more].concat()))
                .collect()
        };
        calibration.observe(&runs(0..4, &[]), true);
        calibration.observe(&runs(4..8, &[]), false);
        calibration.observe(&runs(8..12, &[50]), true);

        let summary = calibration.summary(None).unwrap();
        assert_eq!(summary.observed_edges, 3 + 12 + 1);
        assert_eq!(summary.variable_edges, 12);
        assert_eq!(summary.stability_pct, 25.0);
        assert_eq!(summary.unstable_entries_dropped, 1);
        assert_eq!(summary.reruns_per_entry, 3.0);
        let hint = summary.hints().next().expect("a hint below 90%");
        assert!(hint.contains("stability 25.0%"), "{hint}");
        assert!(hint.contains("12 of the 16 edges"), "{hint}");
        assert!(hint.contains("1 new corpus entry whose"), "{hint}");
        assert!(hint.contains("--no-fork-server"), "{hint}");

        // A target that was stuck says so, whatever its stability.
        let mut steady = Calibration::default();
        steady.observe(&[run(&[1, 2]), run(&[1, 2])], true);
        let stuck = StuckProcesses {
            processes: 2,
            edges_reached: 3,
            edges: 20,
        };
        let hints: Vec<String> = steady.summary(Some(stuck)).unwrap().hints().collect();
        assert_eq!(hints.len(), 1);
        assert!(hints[0].contains("2 times"), "{}", hints[0]);
        assert!(hints[0].contains("3 of the 20 edges"), "{}", hints[0]);

        // One kept for another reason is not one left out.
        calibration.observe(&runs(4..8, &[]), false);
        calibration.kept_all_the_same();
        let summary = calibration.summary(None).unwrap();
        assert_eq!(summary.unstable_entries_dropped, 1);
    }

    /// A process sets up a table on its first input: that run hits edges none
    /// after it does. Three re-runs that agree tell it from a target whose
    /// state goes on changing, and it is not held against the stability.
    #[test]
    fn what_a_process_does_once_is_no_instability() {
        let first = run(&[1, 2, 7, 8]);
        let later = run(&[1, 2, 9]);
        let runs = |reruns: &[&Vec<u8>]| -> Vec<Vec<u8>> {
            [&first]
                .into_iter()
                .chain(reruns.iter().copied())
                .cloned()
                .collect()
        };
        assert!(!settled(&runs(&[])));
        assert!(settled(&runs(&[&first])));
        assert!(!settled(&runs(&[&later])));
        assert!(!settled(&runs(&[&later, &later])));
        assert!(settled(&runs(&[&later, &later, &later])));
        assert!(!settled(&runs(&[&later, &later, &first])));

        let mut calibration = Calibration::default();
        calibration.observe(&runs(&[&later, &later, &later]), true);
        let summary = calibration.summary(None).unwrap();
        assert_eq!((summary.observed_edges, summary.variable_edges), (5, 0));
        assert_eq!(summary.stability_pct, 100.0);
        // State that goes on changing shows in the re-runs.
        calibration.observe(&runs(&[&later, &later, &first, &first]), true);
        assert_eq!(calibration.summary(None).unwrap().variable_edges, 3);
    }

    /// 90% is the mark: at it, no hint; just under, one.
    #[test]
    fn the_hint_starts_below_ninety_percent() {
        let mut calibration = Calibration::default();
        let mut runs = vec![run(&(0..10).collect::<Vec<_>>()); 1 + MAX_RERUNS];
        runs[1].pop();
        calibration.observe(&runs, true);
        let summary = calibration.summary(None).unwrap();
        assert_eq!(summary.stability_pct, 90.0);
        assert_eq!(summary.hints().count(), 0);
        let mut lower = summary;
        lower.stability_pct = 89.9;
        assert_eq!(lower.hints().count(), 1);
    }

    #[test]
    fn runs_agree_when_they_hit_the_same_edges() {
        assert!(same_edges(&[1, 0, 7], &[1, 0, 7]));
        assert!(same_edges(&[1, 0, 7], &[200, 0, 1]));
        assert!(!same_edges(&[1, 0, 7], &[1, 1, 7]));
        assert!(!same_edges(&[1, 0, 7], &[1, 0, 0]));
        // One was cut shorter.
        assert!(same_edges(&[1, 0], &[1, 0, 0, 0]));
        assert!(!same_edges(&[1, 0, 0, 3], &[1, 0]));
        assert!(same_edges(&[], &[0, 0]));
    }
}
