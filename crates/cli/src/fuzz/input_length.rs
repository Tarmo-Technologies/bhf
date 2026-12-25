// SPDX-License-Identifier: Apache-2.0

//! How long the children the builtin loop makes may get: `--len-control`,
//! libFuzzer's `-len_control`, below a ceiling that follows the target.

use super::{initial_length, len_control_step, AUTO_SOFT_CEILING, DEFAULT_MAX_LEN};

/// The length starts as that of the longest seed, and doubles after each
/// `len_control` executions in a row that showed nothing new.
///
/// It grows toward a ceiling, which only rises past the default (4096) when the
/// target is length-sensitive. Below [`AUTO_SOFT_CEILING`] a raise is free, which
/// covers most large-object formats. Above it the ceiling rises only while the
/// raise before it led to new coverage, so that a small-format target is never
/// grown into huge inputs for nothing. With the default `--max-len` it never
/// does.
pub(super) struct InputLength {
    /// Executions with nothing new before the length doubles; 0 for one that is
    /// always `max_len`.
    len_control: usize,
    max_len: usize,
    length: usize,
    ceiling: usize,
    /// Whether an input longer than the default showed something new since the
    /// ceiling was last raised.
    raise_paid_off: bool,
    /// How many executions in a row showed nothing new.
    flat: usize,
}

impl InputLength {
    /// For a run that starts from inputs of these lengths.
    pub(super) fn from_seeds(
        seeds: impl Iterator<Item = usize>,
        len_control: usize,
        max_len: usize,
    ) -> Self {
        let length = match len_control {
            0 => max_len,
            _ => initial_length(seeds, max_len),
        };
        let ceiling = match len_control {
            0 => max_len,
            _ => DEFAULT_MAX_LEN.min(max_len).max(length),
        };
        Self {
            len_control,
            max_len,
            length,
            ceiling,
            raise_paid_off: false,
            flat: 0,
        }
    }

    /// How long a child may get for now.
    pub(super) fn now(&self) -> usize {
        self.length
    }

    /// An input of this run's making ran, and showed something new or did not.
    pub(super) fn ran(&mut self, something_new: bool) {
        // Found among inputs past the default cap: the target is
        // length-sensitive.
        self.raise_paid_off |= something_new && self.length > DEFAULT_MAX_LEN;
        (self.length, self.flat) = len_control_step(
            self.length,
            self.ceiling,
            self.len_control,
            self.flat,
            something_new,
        );
        let stuck = self.len_control != 0
            && self.length >= self.ceiling
            && self.ceiling < self.max_len
            && self.flat >= self.len_control;
        if stuck && (self.ceiling < AUTO_SOFT_CEILING.min(self.max_len) || self.raise_paid_off) {
            self.ceiling = self.ceiling.saturating_mul(2).min(self.max_len);
            self.length = self.ceiling;
            self.raise_paid_off = false;
            self.flat = 0;
        }
    }

    /// An input of `length` bytes that an earlier run found is worth children: they
    /// may be as long.
    pub(super) fn at_least(&mut self, length: usize) {
        self.length = self.length.max(length);
        self.ceiling = self.ceiling.max(self.length);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(length: &mut InputLength, runs: usize) {
        for _ in 0..runs {
            length.ran(false);
        }
    }

    #[test]
    fn the_length_doubles_when_nothing_is_found_and_stays_while_something_is() {
        let mut length = InputLength::from_seeds([10, 100].into_iter(), 50, DEFAULT_MAX_LEN);
        assert_eq!(length.now(), 100);
        flat(&mut length, 49);
        assert_eq!(length.now(), 100);
        length.ran(true);
        flat(&mut length, 49);
        assert_eq!(length.now(), 100);
        flat(&mut length, 1);
        assert_eq!(length.now(), 200);
        flat(&mut length, 10_000);
        assert_eq!(length.now(), DEFAULT_MAX_LEN, "and no further");
    }

    #[test]
    fn a_ceiling_past_the_free_part_has_to_pay_off() {
        let max_len = 8 * AUTO_SOFT_CEILING;
        let mut length = InputLength::from_seeds([1].into_iter(), 10, max_len);
        flat(&mut length, 10_000);
        assert_eq!(length.now(), AUTO_SOFT_CEILING, "free up to there");
        length.ran(true);
        flat(&mut length, 10_000);
        assert_eq!(length.now(), 2 * AUTO_SOFT_CEILING, "one raise for it");
    }

    #[test]
    fn without_length_control_it_is_the_longest_an_input_may_be() {
        let mut length = InputLength::from_seeds([1].into_iter(), 0, 777);
        flat(&mut length, 1000);
        assert_eq!(length.now(), 777);
    }

    #[test]
    fn what_an_earlier_run_kept_sets_the_least() {
        let mut length = InputLength::from_seeds([1].into_iter(), 10, 100_000);
        length.at_least(9_000);
        assert_eq!(length.now(), 9_000);
        length.at_least(500);
        assert_eq!(length.now(), 9_000);
        flat(&mut length, 10);
        assert_eq!(length.now(), 18_000, "and it grows from there");
    }
}
