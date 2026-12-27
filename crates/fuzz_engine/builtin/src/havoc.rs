// SPDX-License-Identifier: Apache-2.0

//! The havoc stage: a few small random edits of one input, made one on top of
//! the other, as the random stages of AFL and libFuzzer make them.
//!
//! What the edits are matters more than how many of them are stacked. Moving,
//! repeating and removing blocks of the input finds the most, a block of
//! another input comes next, and changing single bytes least, so the weights
//! below follow what each edit found per try on five parsers.

use crate::dictionary::{Dictionary, NESTING_OPENERS};
use crate::rng::MutationRng;

/// What an edit can draw from, beside the input it changes.
pub(crate) struct Sources<'a> {
    /// The longest an edit makes the input. One that is longer already does
    /// not grow.
    pub(crate) max_len: usize,
    pub(crate) dictionary: &'a Dictionary,
    /// Another input, to take blocks of; empty for none.
    pub(crate) donor: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    FlipBit,
    SetByte,
    /// One byte of the input over another.
    CopyByte,
    SetPrintable,
    SetDigit,
    Add8,
    Add16,
    Add32,
    Boundary8,
    Boundary16,
    Boundary32,
    DeleteBlock,
    /// Insert a copy of a block of the input somewhere in it.
    RepeatBlock,
    /// Copy a block of the input over another part of it.
    MoveBlock,
    SwapBlocks,
    Shuffle,
    /// Insert a block of one repeated byte.
    InsertRun,
    /// Overwrite a block with one repeated byte.
    SetRun,
    InsertRandom,
    InsertToken,
    SetToken,
    InsertDonor,
    SetDonor,
    /// The front of the input, then the donor from some place on.
    Crossover,
    /// Another value for a number written in digits.
    Number,
    /// Double a run of `[`, `{`, `(` or `<`: a parser that recurses once for
    /// each goes twice as deep.
    Nest,
}

/// How often each edit is drawn.
const WEIGHTS: [(Edit, usize); 26] = [
    (Edit::FlipBit, 3),
    (Edit::SetByte, 3),
    (Edit::CopyByte, 2),
    (Edit::SetPrintable, 2),
    (Edit::SetDigit, 1),
    (Edit::Add8, 2),
    (Edit::Add16, 2),
    (Edit::Add32, 2),
    (Edit::Boundary8, 2),
    (Edit::Boundary16, 1),
    (Edit::Boundary32, 2),
    (Edit::DeleteBlock, 8),
    (Edit::RepeatBlock, 6),
    (Edit::MoveBlock, 5),
    (Edit::SwapBlocks, 1),
    (Edit::Shuffle, 1),
    (Edit::InsertRun, 4),
    (Edit::SetRun, 4),
    (Edit::InsertRandom, 2),
    (Edit::InsertToken, 2),
    (Edit::SetToken, 2),
    (Edit::InsertDonor, 4),
    (Edit::SetDonor, 3),
    (Edit::Crossover, 3),
    (Edit::Number, 3),
    (Edit::Nest, 2),
];

const TOTAL_WEIGHT: usize = {
    let (mut total, mut index) = (0, 0);
    while index < WEIGHTS.len() {
        total += WEIGHTS[index].1;
        index += 1;
    }
    total
};

/// Each edit as many times as its weight: one draw picks an edit.
const DECK: [Edit; TOTAL_WEIGHT] = {
    let mut deck = [Edit::FlipBit; TOTAL_WEIGHT];
    let (mut at, mut index) = (0, 0);
    while index < WEIGHTS.len() {
        let mut copies = 0;
        while copies < WEIGHTS[index].1 {
            deck[at] = WEIGHTS[index].0;
            at += 1;
            copies += 1;
        }
        index += 1;
    }
    deck
};

/// The values AFL writes: at the ends of a type, and around the sizes of
/// buffers.
const BOUNDARY_8: [i8; 9] = [-128, -1, 0, 1, 16, 32, 64, 100, 127];
const BOUNDARY_16: [i16; 10] = [-32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767];
const BOUNDARY_32: [i32; 8] = [
    i32::MIN,
    -100_663_046,
    -32769,
    32768,
    65535,
    65536,
    100_663_045,
    i32::MAX,
];
const BOUNDARY_DECIMAL: [u64; 12] = [
    0,
    127,
    255,
    256,
    32767,
    65535,
    65536,
    i32::MAX as u64,
    1 << 31,
    u32::MAX as u64,
    i64::MAX as u64,
    u64::MAX,
];

/// The largest amount added to or taken from a number.
const MAX_STEP: usize = 35;
/// The longest run of one byte inserted.
const MAX_RUN: usize = 128;

/// Edit `input` in place. Returns whether bytes of the donor are in it.
/// Leaves it unchanged only where no edit can change it: an empty input with
/// nothing to insert, or a `max_len` of zero.
pub(crate) fn havoc(input: &mut Vec<u8>, sources: &Sources<'_>, rng: &mut MutationRng) -> bool {
    // One edit half of the time, two a quarter of it, up to sixteen.
    let edits = 1usize << rng.next_u64().trailing_zeros().min(4);
    let mut from_donor = false;
    let mut made = 0;
    // An edit that does not fit this input (too short for it, no donor) or
    // that changes nothing is replaced by another.
    for _ in 0..edits * 16 {
        if made == edits {
            break;
        }
        let edit = DECK[below(rng, DECK.len())];
        if apply(input, edit, sources, rng) {
            made += 1;
            from_donor |= matches!(edit, Edit::InsertDonor | Edit::SetDonor | Edit::Crossover);
        }
    }
    from_donor
}

/// A number below `limit`, which is not zero.
fn below(rng: &mut MutationRng, limit: usize) -> usize {
    ((u128::from(rng.next_u64()) * limit as u128) >> 64) as usize
}

/// The length of a block, 1 to `limit`: short ones mostly, each power of two
/// up to 128 as likely the bound, and one time in 16 any length.
fn block_len(rng: &mut MutationRng, limit: usize) -> usize {
    let bound = if below(rng, 16) == 0 {
        limit
    } else {
        limit.min(1 << below(rng, 8))
    };
    1 + below(rng, bound)
}

/// Put `value` over `input` at `at`. False when it is there already.
fn overwrite(input: &mut [u8], at: usize, value: &[u8]) -> bool {
    let target = &mut input[at..at + value.len()];
    if target == value {
        return false;
    }
    target.copy_from_slice(value);
    true
}

/// Insert as much of `value` at `at` as there is room for.
fn insert(input: &mut Vec<u8>, at: usize, value: &[u8], max_len: usize) -> bool {
    let room = max_len.saturating_sub(input.len());
    let value = &value[..value.len().min(room)];
    if value.is_empty() {
        return false;
    }
    input.splice(at..at, value.iter().copied());
    true
}

/// Insert a copy of `input[from..from + len]` at `at`.
fn insert_own(input: &mut Vec<u8>, at: usize, from: usize, len: usize, max_len: usize) -> bool {
    let len = len.min(max_len.saturating_sub(input.len()));
    if len == 0 {
        return false;
    }
    let old_len = input.len();
    input.resize(old_len + len, 0);
    input.copy_within(at..old_len, at + len);
    // The block, where the insertion has moved it to.
    if from >= at {
        input.copy_within(from + len..from + 2 * len, at);
    } else if from + len <= at {
        input.copy_within(from..from + len, at);
    } else {
        let before = at - from;
        input.copy_within(from..at, at);
        input.copy_within(at + len..at + 2 * len - before, at + before);
    }
    true
}

fn insert_run(input: &mut Vec<u8>, at: usize, byte: u8, len: usize, max_len: usize) -> bool {
    let len = len.min(max_len.saturating_sub(input.len()));
    if len == 0 {
        return false;
    }
    input.splice(at..at, std::iter::repeat_n(byte, len));
    true
}

/// Make one edit. False when this input has no place for it, or it changed
/// nothing.
fn apply(input: &mut Vec<u8>, edit: Edit, sources: &Sources<'_>, rng: &mut MutationRng) -> bool {
    let len = input.len();
    let max_len = sources.max_len;
    let shortest = match edit {
        Edit::InsertRun | Edit::InsertRandom | Edit::InsertToken | Edit::InsertDonor => 0,
        Edit::Add16 | Edit::Boundary16 | Edit::DeleteBlock | Edit::MoveBlock => 2,
        Edit::Shuffle | Edit::Crossover | Edit::SwapBlocks => 2,
        Edit::Add32 | Edit::Boundary32 => 4,
        _ => 1,
    };
    if len < shortest {
        return false;
    }
    match edit {
        Edit::FlipBit => {
            input[below(rng, len)] ^= 1 << below(rng, 8);
            true
        }
        Edit::SetByte => {
            let value = rng.next_u8();
            overwrite(input, below(rng, len), &[value])
        }
        Edit::CopyByte => {
            let value = input[below(rng, len)];
            overwrite(input, below(rng, len), &[value])
        }
        Edit::SetPrintable => {
            let value = b' ' + below(rng, 95) as u8;
            overwrite(input, below(rng, len), &[value])
        }
        Edit::SetDigit => {
            let value = b'0' + below(rng, 10) as u8;
            overwrite(input, below(rng, len), &[value])
        }
        Edit::Add8 => add::<1>(input, rng),
        Edit::Add16 => add::<2>(input, rng),
        Edit::Add32 => add::<4>(input, rng),
        Edit::Boundary8 => {
            let value = BOUNDARY_8[below(rng, BOUNDARY_8.len())];
            overwrite(input, below(rng, len), &value.to_ne_bytes())
        }
        Edit::Boundary16 => {
            let value = if rng.coin() {
                BOUNDARY_16[below(rng, BOUNDARY_16.len())]
            } else {
                i16::from(BOUNDARY_8[below(rng, BOUNDARY_8.len())])
            };
            let bytes = if rng.coin() {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            overwrite(input, below(rng, len - 1), &bytes)
        }
        Edit::Boundary32 => {
            let value = match below(rng, 3) {
                0 => BOUNDARY_32[below(rng, BOUNDARY_32.len())],
                1 => i32::from(BOUNDARY_16[below(rng, BOUNDARY_16.len())]),
                _ => i32::from(BOUNDARY_8[below(rng, BOUNDARY_8.len())]),
            };
            let bytes = if rng.coin() {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            overwrite(input, below(rng, len - 3), &bytes)
        }
        Edit::DeleteBlock => {
            let block = block_len(rng, len - 1);
            let at = below(rng, len - block + 1);
            input.drain(at..at + block);
            true
        }
        Edit::RepeatBlock => {
            let block = block_len(rng, len);
            let from = below(rng, len - block + 1);
            insert_own(input, below(rng, len + 1), from, block, max_len)
        }
        Edit::MoveBlock => {
            let block = block_len(rng, len - 1);
            let from = below(rng, len - block + 1);
            let to = below(rng, len - block + 1);
            if input[from..from + block] == input[to..to + block] {
                return false;
            }
            input.copy_within(from..from + block, to);
            true
        }
        Edit::SwapBlocks => {
            let block = block_len(rng, len / 2);
            let first = below(rng, len - 2 * block + 1);
            let second = first + block + below(rng, len - 2 * block - first + 1);
            let (front, back) = input.split_at_mut(second);
            let (first, second) = (&mut front[first..first + block], &mut back[..block]);
            if first == second {
                return false;
            }
            first.swap_with_slice(second);
            true
        }
        Edit::Shuffle => {
            let block = 2 + below(rng, (len - 1).min(7));
            let at = below(rng, len - block + 1);
            let mut before = [0u8; 8];
            before[..block].copy_from_slice(&input[at..at + block]);
            for last in (1..block).rev() {
                input.swap(at + last, at + below(rng, last + 1));
            }
            input[at..at + block] != before[..block]
        }
        Edit::InsertRun => {
            let run = block_len(rng, MAX_RUN);
            let byte = run_byte(input, rng);
            insert_run(input, below(rng, len + 1), byte, run, max_len)
        }
        Edit::SetRun => {
            let run = block_len(rng, len);
            let byte = run_byte(input, rng);
            let at = below(rng, len - run + 1);
            let target = &mut input[at..at + run];
            if target.iter().all(|old| *old == byte) {
                return false;
            }
            target.fill(byte);
            true
        }
        Edit::InsertRandom => {
            let bytes = (rng.next_u64() as u32).to_le_bytes();
            let count = 1 + below(rng, bytes.len());
            insert(input, below(rng, len + 1), &bytes[..count], max_len)
        }
        Edit::InsertToken => {
            let Some(token) = sources.dictionary.choose(rng) else {
                return false;
            };
            insert(input, below(rng, len + 1), token, max_len)
        }
        Edit::SetToken => match sources.dictionary.choose(rng) {
            Some(token) if token.len() <= len => {
                overwrite(input, below(rng, len - token.len() + 1), token)
            }
            _ => false,
        },
        Edit::InsertDonor => {
            let donor = sources.donor;
            if donor.is_empty() {
                return false;
            }
            let block = block_len(rng, donor.len());
            let from = below(rng, donor.len() - block + 1);
            let at = below(rng, len + 1);
            insert(input, at, &donor[from..from + block], max_len)
        }
        Edit::SetDonor => {
            let donor = sources.donor;
            if donor.is_empty() {
                return false;
            }
            let block = block_len(rng, donor.len().min(len));
            let from = below(rng, donor.len() - block + 1);
            let at = below(rng, len - block + 1);
            overwrite(input, at, &donor[from..from + block])
        }
        Edit::Crossover => {
            let donor = sources.donor;
            if donor.len() < 2 {
                return false;
            }
            let keep = 1 + below(rng, len - 1);
            let from = below(rng, donor.len() - 1);
            let room = max_len.saturating_sub(keep);
            let tail = &donor[from..];
            let tail = &tail[..tail.len().min(room)];
            if input[keep..] == *tail {
                return false;
            }
            input.truncate(keep);
            input.extend_from_slice(tail);
            true
        }
        Edit::Number => number(input, max_len, rng),
        Edit::Nest => nest(input, max_len, rng),
    }
}

/// The byte of a run: any, or one the input has.
fn run_byte(input: &[u8], rng: &mut MutationRng) -> u8 {
    if input.is_empty() || rng.coin() {
        rng.next_u8()
    } else {
        input[below(rng, input.len())]
    }
}

/// Add up to [`MAX_STEP`] to a number of `N` bytes, or take it away, in
/// either byte order.
fn add<const N: usize>(input: &mut [u8], rng: &mut MutationRng) -> bool {
    let at = below(rng, input.len() - N + 1);
    let step = 1 + below(rng, MAX_STEP) as u32;
    let big_endian = N > 1 && rng.coin();
    let step = if rng.coin() {
        step
    } else {
        step.wrapping_neg()
    };
    let field = &mut input[at..at + N];
    if big_endian {
        field.reverse();
    }
    let mut word = [0u8; 4];
    word[..N].copy_from_slice(field);
    let sum = u32::from_le_bytes(word).wrapping_add(step).to_le_bytes();
    field.copy_from_slice(&sum[..N]);
    if big_endian {
        field.reverse();
    }
    true
}

/// Give a number written in digits another value.
fn number(input: &mut Vec<u8>, max_len: usize, rng: &mut MutationRng) -> bool {
    let len = input.len();
    let near = below(rng, len);
    let Some(digit) = (near..len)
        .chain(0..near)
        .find(|index| input[*index].is_ascii_digit())
    else {
        return false;
    };
    let start = input[..digit]
        .iter()
        .rposition(|byte| !byte.is_ascii_digit())
        .map_or(0, |before| before + 1);
    let end = input[digit..]
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .map_or(len, |after| digit + after);
    let value = input[start..end].iter().fold(0u64, |value, digit| {
        value.wrapping_mul(10).wrapping_add(u64::from(digit - b'0'))
    });
    let value = match below(rng, 6) {
        0 => value.wrapping_add(1),
        1 => value.wrapping_sub(1),
        2 => value / 2,
        3 => value.wrapping_mul(2),
        4 => rng.next_u64() % value.saturating_mul(value).max(10),
        _ => BOUNDARY_DECIMAL[below(rng, BOUNDARY_DECIMAL.len())],
    };
    let digits = value.to_string();
    if input[start..end] == *digits.as_bytes() || len - (end - start) + digits.len() > max_len {
        return false;
    }
    input.splice(start..end, digits.bytes());
    true
}

/// Double the longest run of one of the nesting openers the input has, at
/// least to sixteen.
fn nest(input: &mut Vec<u8>, max_len: usize, rng: &mut MutationRng) -> bool {
    let first = below(rng, NESTING_OPENERS.len());
    let Some(opener) = (0..NESTING_OPENERS.len())
        .map(|step| NESTING_OPENERS[(first + step) % NESTING_OPENERS.len()])
        .find(|opener| input.contains(opener))
    else {
        return false;
    };
    let (mut start, mut longest, mut run) = (0, 0, 0);
    for (index, byte) in input.iter().enumerate() {
        run = if *byte == opener { run + 1 } else { 0 };
        if run > longest {
            (start, longest) = (index + 1 - run, run);
        }
    }
    insert_run(input, start, opener, longest.max(16), max_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dictionary(tokens: &[&[u8]]) -> Dictionary {
        Dictionary::from_tokens(tokens)
    }

    /// How many children of `base` it takes until one passes `gate`, on
    /// average over ten passes.
    fn children_until(
        base: &[u8],
        tokens: &[&[u8]],
        donor: &[u8],
        gate: impl Fn(&[u8]) -> bool,
    ) -> u64 {
        const LIMIT: u64 = 2_000_000;
        let dictionary = dictionary(tokens);
        let sources = Sources {
            max_len: 4096,
            dictionary: &dictionary,
            donor,
        };
        let mut rng = MutationRng::new(0x6761_7465);
        let mut children = 0;
        let mut child = Vec::new();
        for _ in 0..10 {
            loop {
                assert!(children < LIMIT, "{children} children and no pass");
                children += 1;
                child.clear();
                child.extend_from_slice(base);
                havoc(&mut child, &sources, &mut rng);
                if gate(&child) {
                    break;
                }
            }
        }
        children / 10
    }

    /// The edits a parser's next step takes: each is reached, and in the
    /// order of children the design was measured to take. A gate this stage
    /// lost would be one the engine never passes.
    #[test]
    fn the_edits_parsers_ask_for_are_within_reach() {
        let base: Vec<u8> = (0..32u8).map(|n| 0x80 + n).collect();
        let expect = |what: &str, took: u64, at_most: u64| {
            assert!(took <= at_most, "{what}: {took} children, over {at_most}");
        };
        let same_but = |child: &[u8], places: &[usize]| {
            child.len() == base.len()
                && base
                    .iter()
                    .zip(child)
                    .enumerate()
                    .all(|(index, (old, new))| (old != new) == places.contains(&index))
        };
        expect(
            "two bytes apart",
            children_until(&base, &[], &[], |child| same_but(child, &[3, 20])),
            400_000,
        );
        expect(
            "a carry in a big-endian number",
            children_until(b"\x00\xff\x99\x99", &[], &[], |child| {
                child == b"\x01\x00\x99\x99"
            }),
            4_000,
        );
        expect(
            "the largest big-endian length",
            children_until(&base, &[], &[], |child| {
                child.len() == base.len() && child[8..12] == [0x7f, 0xff, 0xff, 0xff]
            }),
            60_000,
        );
        expect(
            "four bytes out of the middle",
            children_until(&base, &[], &[], |child| {
                child.len() == 28 && child[..8] == base[..8] && child[24..] == base[28..]
            }),
            2_000,
        );
        expect(
            "a run of 64",
            children_until(&base, &[], &[], |child| {
                child.chunk_by(|a, b| a == b).any(|run| run.len() >= 64)
            }),
            3_000,
        );
        expect(
            "a token over a tag",
            children_until(&base, &[b"tRNS"], &[], |child| {
                child.len() == base.len() && child[12..16] == *b"tRNS"
            }),
            10_000,
        );
        expect(
            "a number past 16 bits",
            children_until(b"width=100;", &[], &[], |child| {
                child
                    .split(|byte| !byte.is_ascii_digit())
                    .filter_map(|digits| std::str::from_utf8(digits).ok()?.parse::<u64>().ok())
                    .any(|value| value > 65_535)
                    && child.starts_with(b"width=")
            }),
            2_000,
        );
        expect(
            "a block of another input",
            children_until(&base, &[], b"....<item/>....", |child| {
                child.windows(7).any(|window| window == b"<item/>")
            }),
            4_000,
        );
        expect(
            "sixteen more brackets",
            children_until(b"[1,2]", &[], &[], |child| {
                child.iter().filter(|byte| **byte == b'[').count() > 16
            }),
            400,
        );
    }

    /// Whatever the input, an edit stays within the length it was given and
    /// changes something.
    #[test]
    fn an_edit_keeps_to_the_length_and_changes_the_input() {
        let dictionary = dictionary(&[b"token", b"x"]);
        let mut rng = MutationRng::new(7);
        let donor: Vec<u8> = (0..500u32).map(|n| n as u8).collect();
        for len in [0usize, 1, 2, 3, 4, 5, 9, 64, 300] {
            let base: Vec<u8> = (0..len).map(|n| b"a1[ \xff"[n % 5]).collect();
            for max_len in [len.max(1), len + 1, len + 40] {
                let sources = Sources {
                    max_len,
                    dictionary: &dictionary,
                    donor: &donor,
                };
                let mut unchanged = 0;
                for _ in 0..2_000 {
                    let mut child = base.clone();
                    havoc(&mut child, &sources, &mut rng);
                    assert!(child.len() <= max_len, "{} > {max_len}", child.len());
                    unchanged += usize::from(child == base);
                }
                // Two edits can cancel out, one cannot.
                assert!(unchanged < 100, "len {len}: {unchanged} of 2000 unchanged");
            }
        }
    }

    /// An input longer than the limit is edited, not cut, and does not grow.
    #[test]
    fn an_input_past_the_limit_does_not_grow() {
        let dictionary = dictionary(&[b"token"]);
        let base = vec![b'a'; 100];
        let sources = Sources {
            max_len: 10,
            dictionary: &dictionary,
            donor: b"donor",
        };
        let mut rng = MutationRng::new(11);
        for _ in 0..2_000 {
            let mut child = base.clone();
            havoc(&mut child, &sources, &mut rng);
            assert!(child.len() <= base.len());
        }
    }

    /// The donor is reported when it gave bytes, and never when there is none.
    #[test]
    fn a_child_knows_whether_it_has_a_second_parent() {
        let dictionary = dictionary(&[]);
        let base = vec![0u8; 40];
        let children = |donor: &[u8]| {
            let sources = Sources {
                max_len: 4096,
                dictionary: &dictionary,
                donor,
            };
            let mut rng = MutationRng::new(3);
            (0..5_000)
                .map(|_| {
                    let mut child = base.clone();
                    let from_donor = havoc(&mut child, &sources, &mut rng);
                    (from_donor, child)
                })
                .collect::<Vec<_>>()
        };
        let donor: Vec<u8> = (1..200u8).collect();
        let made = children(&donor);
        let from_donor = made.iter().filter(|(from_donor, _)| *from_donor).count();
        assert!((500..3_000).contains(&from_donor), "{from_donor}");
        assert!(children(&[]).iter().all(|(from_donor, _)| !from_donor));
    }

    /// The copy of a block, wherever it goes: before the block, after it, and
    /// into the middle of it.
    #[test]
    fn a_block_is_repeated_as_it_was() {
        for (at, expected) in [
            (0, &b"cdeabcdefg"[..]),
            (2, b"abcdecdefg"),
            (3, b"abccdedefg"),
            (4, b"abcdcdeefg"),
            (5, b"abcdecdefg"),
            (7, b"abcdefgcde"),
        ] {
            let mut input = b"abcdefg".to_vec();
            assert!(insert_own(&mut input, at, 2, 3, 100));
            assert_eq!(
                String::from_utf8_lossy(&input),
                String::from_utf8_lossy(expected),
                "at {at}"
            );
        }
        // As much of it as there is room for.
        let mut input = b"abcdefg".to_vec();
        assert!(insert_own(&mut input, 0, 2, 3, 8));
        assert_eq!(input, b"cabcdefg");
        assert!(!insert_own(&mut input, 0, 2, 3, 8));
    }

    #[test]
    fn a_number_keeps_the_text_around_it() {
        let mut rng = MutationRng::new(5);
        let mut values = std::collections::BTreeSet::new();
        for _ in 0..3_000 {
            let mut input = b"a=100;".to_vec();
            if number(&mut input, 4096, &mut rng) {
                assert!(input.starts_with(b"a=") && input.ends_with(b";"));
                let digits = std::str::from_utf8(&input[2..input.len() - 1]).unwrap();
                values.insert(digits.parse::<u64>().unwrap());
            }
        }
        for value in [99, 101, 50, 200, 65_536, u64::MAX] {
            assert!(values.contains(&value), "{value}");
        }
        assert!(!number(&mut b"none".to_vec(), 4096, &mut rng));
    }

    #[test]
    fn every_edit_is_drawn_and_as_often_as_its_weight() {
        for (edit, weight) in WEIGHTS {
            assert_eq!(DECK.iter().filter(|drawn| **drawn == edit).count(), weight);
        }
        assert_eq!(DECK.len(), 72);
    }
}
