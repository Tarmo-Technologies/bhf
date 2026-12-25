// SPDX-License-Identifier: Apache-2.0

//! Looks for a part of a sink's argument in the current input. A hook does so
//! with every sink the target reaches, so the search goes through the input
//! once, and does not compare with the library's `memcmp`, which in a
//! sanitized target is the sanitizer's. It takes no memory from the heap.

use memchr::memmem;

/// How many bytes in a row count as taken from the input. A run of one to
/// three is in almost any input by chance.
pub const MIN_RUN: usize = 4;

/// The first run of `text`, of [`MIN_RUN`] bytes or more, that is in `input`
/// too: where in `input` it is, and for how many bytes the two agree.
pub fn first_run(text: &[u8], input: &[u8]) -> Option<(usize, usize)> {
    let starts = Starts::of(text);
    let mut found = None;
    // Only a run that begins before the one that was found is of interest.
    let mut before = text;
    for (at, start) in input.windows(MIN_RUN).enumerate() {
        if !starts.may_have(start) {
            continue;
        }
        if let Some(from) = memmem::find(before, start) {
            found = Some((from, at));
            before = &text[..from + MIN_RUN - 1];
        }
    }
    let (from, at) = found?;
    let both = text[from..].iter().zip(&input[at..]);
    Some((at, both.take_while(|(a, b)| a == b).count()))
}

/// The [`MIN_RUN`] bytes each run of a text begins with. One bit stands for
/// several, so it may seem to have one that it has not.
struct Starts([u64; 256]);

impl Starts {
    fn of(text: &[u8]) -> Self {
        let mut starts = Self([0; 256]);
        for start in text.windows(MIN_RUN) {
            let (word, bit) = Self::bit(start);
            starts.0[word] |= bit;
        }
        starts
    }

    fn may_have(&self, start: &[u8]) -> bool {
        let (word, bit) = Self::bit(start);
        self.0[word] & bit != 0
    }

    fn bit(start: &[u8]) -> (usize, u64) {
        let bytes = u32::from_ne_bytes([start[0], start[1], start[2], start[3]]);
        let hash = bytes.wrapping_mul(0x9e37_79b1) >> 18;
        ((hash / 64) as usize, 1 << (hash % 64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`first_run`] as one would say it: the first start of `text` that is
    /// anywhere in `input`, at the first place it is.
    fn plainly(text: &[u8], input: &[u8]) -> Option<(usize, usize)> {
        (0..=text.len().checked_sub(MIN_RUN)?).find_map(|from| {
            let start = &text[from..from + MIN_RUN];
            let at = input.windows(MIN_RUN).position(|window| window == start)?;
            let both = text[from..].iter().zip(&input[at..]);
            Some((at, both.take_while(|(a, b)| a == b).count()))
        })
    }

    /// Texts and inputs of few different bytes, so that they have runs in
    /// common more often than not, and often the same one in several places.
    #[test]
    fn a_search_finds_what_a_plain_one_does() {
        let mut state = 1u32;
        let mut next = |below: u32| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) % below
        };
        let (mut found, mut missed) = (0, 0);
        for _ in 0..20_000 {
            let letters = 2 + next(5);
            let mut bytes = |most| -> Vec<u8> {
                let len = next(most);
                (0..len).map(|_| b'a' + next(letters) as u8).collect()
            };
            let (text, input) = (bytes(40), bytes(90));
            let run = first_run(&text, &input);
            assert_eq!(run, plainly(&text, &input), "{text:?} in {input:?}");
            match run {
                Some(_) => found += 1,
                None => missed += 1,
            }
        }
        assert!(
            found > 5_000 && missed > 5_000,
            "{found} found, {missed} not"
        );
    }

    /// Bytes of all values, and texts long enough to fill the table of starts.
    #[test]
    fn a_long_text_is_found_too() {
        let mut state = 7u32;
        let mut bytes = |len: usize| -> Vec<u8> {
            let mut next = || {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (state >> 16) as u8
            };
            (0..len).map(|_| next()).collect()
        };
        for text_len in [4, 300, 3_000] {
            let mut text = bytes(text_len);
            let mut input = bytes(1_000);
            assert_eq!(first_run(&text, &input), plainly(&text, &input));
            // One run in common, near the end of both.
            let run = &mut text[text_len - 4..];
            input[900..904].copy_from_slice(run);
            input[904] = 0;
            assert_eq!(first_run(&text, &input), plainly(&text, &input));
            assert!(first_run(&text, &input).is_some());
        }
    }
}
