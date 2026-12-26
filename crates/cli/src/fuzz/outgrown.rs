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
}

impl Known {
    /// How many have to.
    const ENOUGH: usize = 4;

    /// The persistent process ended on an input without a word, which then ran
    /// `alone`.
    pub(super) fn ran(&self, alone: &HarnessRun) {
        let too_much = rss_limit_report().rule_id;
        let report = alone.sanitizer.as_ref();
        if report.is_some_and(|report| report.rule_id == too_much) {
            self.on_their_own.fetch_add(1, Ordering::Relaxed);
        } else {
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
}
