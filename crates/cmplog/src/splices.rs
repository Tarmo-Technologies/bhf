// SPDX-License-Identifier: Apache-2.0

//! Input-to-state replacements (RedQueen): what the comparisons one run of an
//! input made suggest changing in that input.
//!
//! A comparison of a value that is in the input with one that is not is
//! passed, or failed the other way, by an input that holds the second value
//! where the first one is. Each such change is tried once: the input and its
//! comparisons do not change, so trying one again runs the same input again.

use crate::ring::Record;
use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};

/// The most replacements of one strength kept for one input.
const MAX_SPLICES: usize = 2048;
/// The most places one operand is replaced at. An input can hold a short
/// operand almost everywhere.
const MAX_PLACES: usize = 24;
/// Of [`MAX_PLACES`], how many are the operand's first ones: a header is at
/// the front of an input. The rest are spread over what follows.
const FIRST_PLACES: usize = 8;
/// An operand found in more places than this says little about which of them
/// was compared.
const FEW_PLACES: usize = 8;

/// One replacement of a part of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Splice {
    offset: u32,
    /// Where in [`Splices::values`] the new bytes are.
    value: u32,
    old_len: u8,
    new_len: u8,
}

/// The replacements one input's comparisons suggest, each handed out once.
#[derive(Debug, Clone, Default)]
pub struct Splices {
    /// Operands of two bytes and more in the width they were compared at,
    /// and strings, found in a few places.
    strong: Vec<Splice>,
    /// The rest: single bytes, narrowed and neighbouring values, and operands
    /// found in many places.
    weak: Vec<Splice>,
    values: Vec<u8>,
}

impl Splices {
    /// The replacements `records`, the comparisons a run of `input` made,
    /// suggest for it, in an order `seed` gives.
    pub fn of<'a>(records: impl IntoIterator<Item = Record<'a>>, input: &[u8], seed: u64) -> Self {
        let mut found = Finder {
            input,
            pairs: BytePairs::of(input),
            splices: Self::default(),
            seen: HashSet::new(),
        };
        for record in records {
            for (from, to, from_constant) in [
                (record.a, record.b, record.constant_a),
                (record.b, record.a, record.constant_b),
            ] {
                // The program's own constant is not the input's.
                if from_constant || from == to {
                    continue;
                }
                if record.integer {
                    found.number(from, to);
                } else {
                    found.bytes(from, to);
                }
            }
        }
        let mut splices = found.splices;
        let mut state = seed;
        shuffle(&mut splices.strong, &mut state);
        shuffle(&mut splices.weak, &mut state);
        splices.strong.shrink_to_fit();
        splices.weak.shrink_to_fit();
        splices.values.shrink_to_fit();
        splices
    }

    /// How many replacements are left.
    pub fn len(&self) -> usize {
        self.strong.len() + self.weak.len()
    }

    pub fn is_empty(&self) -> bool {
        self.strong.is_empty() && self.weak.is_empty()
    }

    /// Give up all but `most` of the replacements, the weak ones first, and
    /// the memory they take.
    pub fn truncate(&mut self, most: usize) {
        self.weak.truncate(most.saturating_sub(self.strong.len()));
        self.strong.truncate(most);
        let mut values = Vec::new();
        for splice in self.strong.iter_mut().chain(&mut self.weak) {
            let from = splice.value as usize;
            splice.value = values.len() as u32;
            values.extend_from_slice(&self.values[from..from + usize::from(splice.new_len)]);
        }
        self.values = values;
        self.values.shrink_to_fit();
        self.strong.shrink_to_fit();
        self.weak.shrink_to_fit();
    }

    /// Give up all but the part of the replacements that falls to `worker` of
    /// `workers`, and the memory they take. Which part one is of goes by what it
    /// does, so workers that ran the same input divide its replacements.
    pub fn keep_part(&mut self, worker: u32, workers: u32) {
        let falls_to_it = |splice: &Splice| {
            let from = splice.value as usize;
            let value = &self.values[from..from + usize::from(splice.new_len)];
            let mut hasher = DefaultHasher::new();
            (splice.offset, splice.old_len, value).hash(&mut hasher);
            hasher.finish() % u64::from(workers.max(1)) == u64::from(worker)
        };
        self.strong.retain(falls_to_it);
        self.weak.retain(falls_to_it);
        self.truncate(usize::MAX);
    }

    /// How many are left of the replacements most likely to matter.
    pub fn strong_len(&self) -> usize {
        self.strong.len()
    }

    /// The bytes this holds on to.
    pub fn footprint(&self) -> usize {
        (self.strong.capacity() + self.weak.capacity()) * std::mem::size_of::<Splice>()
            + self.values.capacity()
    }

    /// `input` with the next strong replacement made, which is then spent;
    /// `None` when none is left. `input` is what [`Self::of`] was given.
    pub fn next_strong(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let splice = self.strong.pop()?;
        self.apply(splice, input)
    }

    /// As [`Self::next_strong`], of the weak replacements.
    pub fn next_weak(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let splice = self.weak.pop()?;
        self.apply(splice, input)
    }

    fn apply(&self, splice: Splice, input: &[u8]) -> Option<Vec<u8>> {
        let start = splice.offset as usize;
        let end = start + usize::from(splice.old_len);
        let value = splice.value as usize;
        let new = self
            .values
            .get(value..value + usize::from(splice.new_len))?;
        let (before, after) = (input.get(..start)?, input.get(end..)?);
        let mut child = Vec::with_capacity(before.len() + new.len() + after.len());
        child.extend_from_slice(before);
        child.extend_from_slice(new);
        child.extend_from_slice(after);
        Some(child)
    }
}

/// Which pairs of neighbouring bytes an input holds. Nearly every operand of
/// a comparison is not in the input, and this says so without a search.
struct BytePairs {
    pairs: Box<[u64]>,
    bytes: [u64; 4],
}

impl BytePairs {
    fn of(input: &[u8]) -> Self {
        let mut pairs = vec![0u64; (1 << 16) / 64].into_boxed_slice();
        let mut bytes = [0u64; 4];
        for pair in input.windows(2) {
            let index = usize::from(pair[0]) << 8 | usize::from(pair[1]);
            pairs[index / 64] |= 1 << (index % 64);
        }
        for byte in input {
            bytes[usize::from(*byte) / 64] |= 1 << (byte % 64);
        }
        Self { pairs, bytes }
    }

    fn may_hold(&self, operand: &[u8]) -> bool {
        match operand {
            [] => false,
            [byte] => self.bytes[usize::from(*byte) / 64] >> (byte % 64) & 1 == 1,
            _ => operand.windows(2).all(|pair| {
                let index = usize::from(pair[0]) << 8 | usize::from(pair[1]);
                self.pairs[index / 64] >> (index % 64) & 1 == 1
            }),
        }
    }
}

struct Finder<'a> {
    input: &'a [u8],
    pairs: BytePairs,
    splices: Splices,
    /// The replacements entered, as (what, by what): the comparisons of a
    /// loop repeat them.
    seen: HashSet<(Vec<u8>, Vec<u8>)>,
}

impl Finder<'_> {
    /// Two buffers or strings that were compared.
    fn bytes(&mut self, from: &[u8], to: &[u8]) {
        self.enter(from, to, from.len() > 1);
    }

    /// Two numbers that were compared, little-endian and equally wide. The
    /// input can hold the first in either byte order, in fewer bytes than it
    /// was compared in, or written out in digits.
    fn number(&mut self, from: &[u8], to: &[u8]) {
        let width = from.len().min(to.len());
        if width == 0 || width > 8 {
            return;
        }
        let (from, to) = (little_endian(&from[..width]), little_endian(&to[..width]));
        if from == 0 {
            return self.zero(to, width);
        }
        self.both_orders(from, to, width, width > 1 && to != 0);
        let bits = 8 * width as u32;
        let mask = u64::MAX >> (64 - bits);
        // `<` and `>=` part at the constant, `<=` and `>` one after it.
        for beside in [to.wrapping_add(1) & mask, to.wrapping_sub(1) & mask] {
            self.both_orders(from, beside, width, false);
        }
        let mut narrow = width / 2;
        while narrow > 0 && from.max(to) >> (8 * narrow) == 0 {
            self.both_orders(from, to, narrow, false);
            narrow /= 2;
        }
        if from >= 10 {
            let digits = from.to_string();
            for value in [to, to.wrapping_add(1) & mask] {
                self.enter(digits.as_bytes(), value.to_string().as_bytes(), false);
            }
        }
    }

    /// A zero compared with `to`, which can be any of the input's zeros. A
    /// field a small edit fills is left to those; the more bytes `to` has, the
    /// surer it is that nothing but this finds it.
    fn zero(&mut self, to: u64, width: usize) {
        let mut narrow = width;
        while narrow > 1 && to > 0xff && (narrow == 8 || to >> (8 * narrow) == 0) {
            self.both_orders(0, to, narrow, narrow == width && to > 0xffff);
            narrow /= 2;
        }
    }

    fn both_orders(&mut self, from: u64, to: u64, width: usize, strong: bool) {
        let (from_le, to_le) = (from.to_le_bytes(), to.to_le_bytes());
        self.enter(&from_le[..width], &to_le[..width], strong);
        if width > 1 {
            let (from_be, to_be) = (from.to_be_bytes(), to.to_be_bytes());
            self.enter(&from_be[8 - width..], &to_be[8 - width..], strong);
        }
    }

    /// Replace `from` by `to` wherever the input holds it.
    fn enter(&mut self, from: &[u8], to: &[u8], strong: bool) {
        if from == to
            || from.len() > usize::from(u8::MAX)
            || to.len() > usize::from(u8::MAX)
            || !self.pairs.may_hold(from)
        {
            return;
        }
        let places = places(self.input, from);
        if places.is_empty() || !self.seen.insert((from.to_vec(), to.to_vec())) {
            return;
        }
        let list = if strong && places.len() <= FEW_PLACES {
            &mut self.splices.strong
        } else {
            &mut self.splices.weak
        };
        let room = MAX_SPLICES.saturating_sub(list.len());
        if room == 0 {
            return;
        }
        let value = self.splices.values.len();
        self.splices.values.extend_from_slice(to);
        for offset in places.into_iter().take(room) {
            let (Ok(offset), Ok(value)) = (u32::try_from(offset), u32::try_from(value)) else {
                break;
            };
            list.push(Splice {
                offset,
                value,
                old_len: from.len() as u8,
                new_len: to.len() as u8,
            });
        }
    }
}

/// Up to [`MAX_PLACES`] of the offsets `input` holds `operand` at.
fn places(input: &[u8], operand: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut from = 0;
    let stride = input.len() / (MAX_PLACES - FIRST_PLACES + 1);
    while found.len() < MAX_PLACES {
        let Some(at) = input.get(from..).and_then(|rest| find(rest, operand)) else {
            break;
        };
        let at = from + at;
        found.push(at);
        from = at + 1;
        if found.len() >= FIRST_PLACES {
            // On to the next part of the input.
            from = from.max((at / stride.max(1) + 1) * stride);
        }
    }
    found
}

fn find(input: &[u8], operand: &[u8]) -> Option<usize> {
    let (first, rest) = operand.split_first()?;
    let mut from = 0;
    loop {
        let at = from + memchr::memchr(*first, input.get(from..)?)?;
        if input[at + 1..].starts_with(rest) {
            return Some(at);
        }
        from = at + 1;
    }
}

fn little_endian(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Put `items` into an order `state` gives (Fisher and Yates).
fn shuffle<T>(items: &mut [T], state: &mut u64) {
    for last in (1..items.len()).rev() {
        // SplitMix64.
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = *state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;
        items.swap(last, (value % (last as u64 + 1)) as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn integer<'a>(a: &'a [u8], b: &'a [u8], constant_b: bool) -> Record<'a> {
        Record {
            site: 1,
            integer: true,
            constant_a: false,
            constant_b,
            a,
            b,
        }
    }

    fn string<'a>(a: &'a [u8], b: &'a [u8]) -> Record<'a> {
        Record {
            site: 0,
            integer: false,
            constant_a: false,
            constant_b: false,
            a,
            b,
        }
    }

    fn strong(splices: &mut Splices, input: &[u8]) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| splices.next_strong(input)).collect()
    }

    fn weak(splices: &mut Splices, input: &[u8]) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| splices.next_weak(input)).collect()
    }

    /// The 32-bit length of a chunk, big-endian in the file, against a limit:
    /// the first try holds the limit in the file's own order.
    #[test]
    fn a_number_is_replaced_in_the_byte_order_the_input_has_it_in() {
        let limit = 0x7fff_ffffu32.to_le_bytes();
        let length = 0x0001_0203u32.to_le_bytes();
        let input = [9, 9, 0x00, 0x01, 0x02, 0x03, 9];
        let mut splices = Splices::of([integer(&length, &limit, true)], &input, 1);
        assert_eq!(
            strong(&mut splices, &input),
            [[9, 9, 0x7f, 0xff, 0xff, 0xff, 9]]
        );
        let little = [9, 0x03, 0x02, 0x01, 0x00, 9];
        let mut splices = Splices::of([integer(&length, &limit, true)], &little, 1);
        assert_eq!(
            strong(&mut splices, &little),
            [[9, 0xff, 0xff, 0xff, 0x7f, 9]]
        );
    }

    /// Each replacement falls to one of the workers, whatever order each has
    /// them in.
    #[test]
    fn workers_divide_an_inputs_replacements() {
        let input: Vec<u8> = (0..200).collect();
        let pairs: Vec<([u8; 4], [u8; 4])> = (0..40u8)
            .map(|n| ([n, n + 1, n + 2, n + 3], [n ^ 0x5a, 0x77, n, 0x11]))
            .collect();
        let of = |seed| {
            let records = pairs.iter().map(|(a, b)| integer(a, b, true));
            Splices::of(records, &input, seed)
        };
        let children = |mut splices: Splices| {
            let mut all = strong(&mut splices, &input);
            all.extend(weak(&mut splices, &input));
            all
        };
        let whole: HashSet<Vec<u8>> = children(of(1)).into_iter().collect();
        for workers in [1, 3] {
            let mut union = HashSet::new();
            for worker in 0..workers {
                let mut part = of(7 + u64::from(worker));
                let before = part.footprint();
                part.keep_part(worker, workers);
                assert!(part.len() * 4 > whole.len() / workers as usize * 3);
                assert_eq!(part.footprint() < before * 2 / 3, workers > 1);
                for child in children(part) {
                    assert!(union.insert(child), "two workers try it");
                }
            }
            assert_eq!(union, whole);
        }
    }

    /// `if (length > 1000)` is passed by 1001, not by 1000; a 16-bit field is
    /// compared as a 32-bit number; and a number can be written in digits.
    #[test]
    fn neighbours_narrower_forms_and_digits_are_tried_too() {
        let length = 0x0102u32.to_le_bytes();
        let limit = 1000u32.to_le_bytes();
        let record = integer(&length, &limit, true);
        let wide = [0x02, 0x01, 0, 0];
        let mut splices = Splices::of([record], &wide, 1);
        assert_eq!(
            strong(&mut splices, &wide),
            [1000u32.to_le_bytes().to_vec()]
        );
        let tried = weak(&mut splices, &wide);
        for value in [1001u32, 999] {
            assert!(tried.contains(&value.to_le_bytes().to_vec()), "{value}");
        }
        let narrow = [7, 0x01, 0x02, 7];
        let mut splices = Splices::of([record], &narrow, 1);
        assert!(strong(&mut splices, &narrow).is_empty());
        assert!(weak(&mut splices, &narrow).contains(&vec![7, 0x03, 0xe8, 7]));
        let text = b"len=258;";
        let tried = weak(&mut Splices::of([record], text, 1), text);
        assert!(tried.contains(&b"len=1000;".to_vec()));
        assert!(tried.contains(&b"len=1001;".to_vec()));
    }

    /// Strings of different lengths are replaced whole, in both directions
    /// where neither is known to be the program's own.
    #[test]
    fn a_keyword_replaces_the_word_it_was_compared_with() {
        let input = b"<get/>";
        let mut splices = Splices::of([string(b"get", b"subscribe")], input, 1);
        assert_eq!(strong(&mut splices, input), [b"<subscribe/>".to_vec()]);
        let mut constant = string(b"get", b"subscribe");
        constant.constant_a = true;
        assert!(Splices::of([constant], input, 1).is_empty());
    }

    /// Each replacement is handed out once, however often the comparison was
    /// made, and the same seed gives the same order.
    #[test]
    fn a_replacement_is_handed_out_once() {
        let input: Vec<u8> = (0..200u8).collect();
        let words: Vec<[u8; 2]> = (0..100u8).map(|n| [n, n + 1]).collect();
        let records: Vec<Record<'_>> = words
            .iter()
            .chain(&words)
            .map(|word| string(word, b"ZZ"))
            .collect();
        let children = |seed| {
            let mut splices = Splices::of(records.iter().copied(), &input, seed);
            assert_eq!(splices.strong_len(), 100);
            assert_eq!(splices.len(), 100);
            let children = strong(&mut splices, &input);
            assert!(splices.is_empty());
            children
        };
        let first = children(7);
        let distinct: HashSet<&Vec<u8>> = first.iter().collect();
        assert_eq!(distinct.len(), 100);
        assert_eq!(children(7), first);
        assert_ne!(children(8), first);
    }

    /// A gate on a field that is zero in the input is reached from the zeros,
    /// at once when there are few of them.
    #[test]
    fn zeros_are_replaced_by_the_constant_they_were_compared_with() {
        let magic = 0xdead_beefu32.to_le_bytes();
        let input = [0u8; 8];
        let mut splices = Splices::of([integer(&[0; 4], &magic, true)], &input, 3);
        assert_eq!(splices.strong_len(), splices.len());
        let tried = strong(&mut splices, &input);
        assert_eq!(tried.len(), 2 * 5, "each place, in both byte orders");
        assert!(tried.contains(&vec![0, 0, 0, 0, 0xef, 0xbe, 0xad, 0xde]));
        assert!(tried.contains(&vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]));
        // Zeros all over the input: tried after what is surer.
        let zeros = [0u8; 400];
        let splices = Splices::of([integer(&[0; 4], &magic, true)], &zeros, 3);
        assert_eq!((splices.strong_len(), splices.len()), (0, 2 * MAX_PLACES));
        // A 16-bit field compared as 32 bits; a value any edit makes is not
        // worth a try at every zero.
        let port = 8080u32.to_le_bytes();
        let mut splices = Splices::of([integer(&[0; 4], &port, true)], &[7, 0, 0, 7], 3);
        assert_eq!(splices.strong_len(), 0);
        assert!(weak(&mut splices, &[7, 0, 0, 7]).contains(&vec![7, 0x1f, 0x90, 7]));
        assert!(Splices::of([integer(&[0; 4], &[9, 0, 0, 0], true)], &input, 3).is_empty());
    }

    /// `if (count == 0)`: the count is made zero, after what is likelier to
    /// matter.
    #[test]
    fn a_number_compared_with_zero_is_made_zero() {
        let count = 0x0001_0203u32.to_le_bytes();
        let input = [9, 0x03, 0x02, 0x01, 0x00, 9];
        let mut splices = Splices::of([integer(&count, &[0; 4], true)], &input, 1);
        assert_eq!(splices.strong_len(), 0);
        assert!(weak(&mut splices, &input).contains(&vec![9, 0, 0, 0, 0, 9]));
    }

    /// A byte that is everywhere is replaced at a bounded number of places:
    /// the first ones, and others all over the input.
    #[test]
    fn a_common_operand_is_replaced_at_places_spread_over_the_input() {
        let input = vec![b' '; 10_000];
        let found = places(&input, b" ");
        assert_eq!(found.len(), MAX_PLACES);
        assert_eq!(found[..FIRST_PLACES], [0, 1, 2, 3, 4, 5, 6, 7]);
        assert!(found[MAX_PLACES - 1] > 8_000, "{found:?}");
        assert!(found.is_sorted_by(|a, b| a < b));
        // A short input's are all taken.
        assert_eq!(places(b"abababab", b"ab"), [0, 2, 4, 6]);
        assert_eq!(places(b"aaaa", b"aa"), [0, 1, 2]);
        assert!(places(b"", b"a").is_empty());
    }

    /// A list cut short hands out some of what the whole one would have.
    #[test]
    fn a_truncated_list_keeps_its_first_choices() {
        let input: Vec<u8> = (0..200u8).collect();
        let words: Vec<[u8; 2]> = (0..100u8).map(|n| [n, n + 1]).collect();
        let long = [b'L'; 30];
        let records = || {
            words
                .iter()
                .map(|word| string(word, &long))
                .chain([string(&[150], b"weak")])
        };
        let whole: HashSet<Vec<u8>> = {
            let mut splices = Splices::of(records(), &input, 5);
            strong(&mut splices, &input).into_iter().collect()
        };
        let mut splices = Splices::of(records(), &input, 5);
        let before = splices.footprint();
        splices.truncate(10);
        assert_eq!((splices.strong_len(), splices.len()), (10, 10));
        assert!(splices.footprint() < before / 5, "{}", splices.footprint());
        let kept = strong(&mut splices, &input);
        assert_eq!(kept.len(), 10);
        assert!(kept.iter().all(|child| whole.contains(child)));

        // Room for more than there is changes nothing.
        let mut splices = Splices::of(records(), &input, 5);
        splices.truncate(1000);
        assert_eq!((splices.strong_len(), splices.len()), (100, 101));
        assert_eq!(weak(&mut splices, &input).len(), 1);
    }

    /// What is kept is bounded, whatever a target compares.
    #[test]
    fn the_replacements_of_one_input_are_bounded() {
        let input: Vec<u8> = (0..4096u32).map(|n| (n % 251) as u8).collect();
        let operands: Vec<([u8; 4], [u8; 4])> = (0..20_000u32)
            .map(|n| ((n % 251).to_le_bytes(), (n + 1000).to_le_bytes()))
            .collect();
        let splices = Splices::of(operands.iter().map(|(a, b)| integer(a, b, true)), &input, 1);
        assert!(splices.strong_len() <= MAX_SPLICES);
        assert!(splices.len() <= 2 * MAX_SPLICES, "{}", splices.len());
        assert!(splices.footprint() < 96 * 1024, "{}", splices.footprint());
    }
}
