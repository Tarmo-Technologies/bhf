// SPDX-License-Identifier: Apache-2.0

//! Inputs on which the target takes more memory than `--rss-limit-mb`.
//!
//! Such an input fills the persistent process up to the limit and then the process
//! that runs it alone, and nothing about it is quicker the second time. It is run
//! alone because what earlier inputs left in the persistent process counts there as
//! well. Once a few have outgrown the limit on their own, the others are taken to.

use super::{rss_limit_report, HarnessRun};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// What the runs alone have said.
#[derive(Debug, Default)]
pub(super) struct Known {
    on_their_own: AtomicUsize,
    /// One did not.
    adds_up: AtomicBool,
    /// How many were run alone because of [`Self::may_be`].
    stopped_early: AtomicUsize,
}

impl Known {
    /// How many have to.
    const ENOUGH: usize = 4;

    /// The part of the limit that an input on the way there has filled by the time
    /// that the persistent process is stopped early.
    const ON_THE_WAY: usize = 16;

    /// Whether an input may be the first to outgrow the limit, on which the persistent
    /// process was stopped before its time with `resident_mb`. Of a target that hangs
    /// with as much, no more than a few are worth all of that time.
    pub(super) fn may_be(&self, resident_mb: usize, limit_mb: usize) -> bool {
        self.on_their_own.load(Ordering::Relaxed) == 0
            && resident_mb > limit_mb / Self::ON_THE_WAY
            && self.stopped_early.fetch_add(1, Ordering::Relaxed) < Self::ENOUGH
    }

    /// The persistent process ended on an input without a word, which then ran
    /// `alone`.
    pub(super) fn ran(&self, alone: &HarnessRun) {
        let too_much = rss_limit_report().rule_id;
        let report = alone.sanitizer.as_ref();
        if report.is_some_and(|report| report.rule_id == too_much) {
            self.on_their_own.fetch_add(1, Ordering::Relaxed);
        } else if alone.hung.is_none() {
            self.adds_up.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn is_known(&self) -> bool {
        self.on_their_own.load(Ordering::Relaxed) >= Self::ENOUGH
            && !self.adds_up.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_known_once_a_few_outgrew_the_limit_and_all_on_their_own() {
        let known = Known::default();
        let too_much = HarnessRun {
            sanitizer: Some(rss_limit_report()),
            ..HarnessRun::default()
        };
        for _ in 1..Known::ENOUGH {
            known.ran(&too_much);
            assert!(!known.is_known());
        }
        known.ran(&too_much);
        assert!(known.is_known());
        known.ran(&HarnessRun::default());
        known.ran(&too_much);
        assert!(!known.is_known());
    }

    #[test]
    fn an_input_stopped_early_may_be_the_first_to_outgrow_the_limit() {
        let known = Known::default();
        assert!(!known.may_be(100, 2048), "a target may be as large");
        for _ in 0..Known::ENOUGH {
            assert!(known.may_be(300, 2048));
            known.ran(&HarnessRun {
                hung: Some(std::time::Duration::from_secs(1)),
                ..HarnessRun::default()
            });
        }
        assert!(!known.may_be(300, 2048), "it hangs with that much");

        let known = Known::default();
        known.ran(&HarnessRun {
            sanitizer: Some(rss_limit_report()),
            ..HarnessRun::default()
        });
        assert!(!known.may_be(300, 2048), "there is a finding of it");
    }
}
