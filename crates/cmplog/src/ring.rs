// SPDX-License-Identifier: Apache-2.0

//! The records of the comparison ring bhf's C driver fills for one run of one
//! input (`BHF_CMP_SHM`, written by `bhf_cmp_push` in
//! `c_runtime/bhf_driver.c`):
//!
//! ```text
//! [u32 site][u8 flags][u8 len_a][u8 len_b][u8 0][a][b], padded to 4 bytes
//! ```
//!
//! in the byte order of the machine, the operands of an integer comparison
//! little-endian.

use crate::{CmpEntry, CmpKind, CmpLog};
use std::collections::HashSet;

const HEADER: usize = 8;
const IS_INTEGER: u8 = 1;
const CONSTANT_A: u8 = 2;
const CONSTANT_B: u8 = 4;

/// One comparison a run made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// Which comparison of the program it is; 0 for a comparison of buffers or
    /// strings, whose place in the program is not recorded.
    pub site: u32,
    /// An integer comparison, whose operands are little-endian and as wide as
    /// the comparison.
    pub integer: bool,
    /// The operand is a constant of the program.
    pub constant_a: bool,
    pub constant_b: bool,
    pub a: &'a [u8],
    pub b: &'a [u8],
}

/// The records in `bytes`, up to one that does not fit in them.
pub fn records(bytes: &[u8]) -> impl Iterator<Item = Record<'_>> {
    let mut rest = bytes;
    std::iter::from_fn(move || {
        let (header, body) = rest.split_at_checked(HEADER)?;
        let (len_a, len_b) = (usize::from(header[5]), usize::from(header[6]));
        let (a, after) = body.split_at_checked(len_a)?;
        let b = after.get(..len_b)?;
        let whole = (HEADER + len_a + len_b).next_multiple_of(4);
        rest = rest.get(whole..).unwrap_or_default();
        Some(Record {
            site: u32::from_ne_bytes([header[0], header[1], header[2], header[3]]),
            integer: header[4] & IS_INTEGER != 0,
            constant_a: header[4] & CONSTANT_A != 0,
            constant_b: header[4] & CONSTANT_B != 0,
            a,
            b,
        })
    })
}

/// The records in `bytes` as a log to splice from. A target reads a number
/// from its input in either byte order and in fewer bytes than it compares it
/// with, so an integer comparison is entered as wide as it is and as narrow as
/// both of its operands fit, in both orders.
pub fn log(bytes: &[u8]) -> CmpLog {
    let mut log = CmpLog::new();
    let mut seen: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut enter = |site: u32, kind: CmpKind, a: Vec<u8>, b: Vec<u8>| {
        if a != b && seen.insert((a.clone(), b.clone())) {
            log.record(CmpEntry {
                site_id: u64::from(site),
                operand_a: a,
                operand_b: b,
                kind,
            });
        }
    };
    for record in records(bytes) {
        if !record.integer {
            enter(
                record.site,
                CmpKind::BufferEquality,
                record.a.to_vec(),
                record.b.to_vec(),
            );
            continue;
        }
        let width = record.a.len().min(record.b.len());
        let mut widths = [narrowest(record.a, record.b), width];
        widths.sort_unstable();
        for (index, width) in widths.into_iter().enumerate() {
            if index == 1 && widths[0] == width {
                break;
            }
            let (mut a, mut b) = (record.a[..width].to_vec(), record.b[..width].to_vec());
            enter(record.site, CmpKind::IntegerCompare, a.clone(), b.clone());
            a.reverse();
            b.reverse();
            enter(record.site, CmpKind::IntegerCompare, a, b);
        }
    }
    log
}

/// The fewest bytes (1, 2, 4 or 8) that hold both little-endian numbers.
fn narrowest(a: &[u8], b: &[u8]) -> usize {
    let width = a.len().min(b.len());
    let used = |number: &[u8]| {
        number
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(1, |last| last + 1)
    };
    used(a).max(used(b)).next_power_of_two().min(width)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record as the driver writes it.
    fn record(site: u32, flags: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut bytes = site.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&[flags, a.len() as u8, b.len() as u8, 0]);
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    #[test]
    fn records_are_read_back_as_they_were_written() {
        let mut ring = record(7, IS_INTEGER | CONSTANT_B, &[1, 2, 3, 4], &[5, 6, 7, 8]);
        ring.extend(record(0, 0, b"GET ", b"POST /"));
        ring.extend(record(9, IS_INTEGER | CONSTANT_A, &[1], &[2]));
        let read: Vec<Record<'_>> = records(&ring).collect();
        assert_eq!(read.len(), 3);
        assert_eq!(
            read[0],
            Record {
                site: 7,
                integer: true,
                constant_a: false,
                constant_b: true,
                a: &[1, 2, 3, 4],
                b: &[5, 6, 7, 8],
            }
        );
        assert_eq!((read[1].a, read[1].b), (&b"GET "[..], &b"POST /"[..]));
        assert!(!read[1].integer);
        assert_eq!((read[2].site, read[2].constant_a), (9, true));
    }

    /// A target can write over the ring, or die while the driver writes to it.
    #[test]
    fn a_record_that_does_not_fit_ends_the_reading() {
        let mut ring = record(1, IS_INTEGER, &[1, 0], &[2, 0]);
        let whole = ring.len();
        ring.extend(record(2, 0, &[b'x'; 32], &[b'y'; 32]));
        for cut in whole..ring.len() {
            assert_eq!(records(&ring[..cut]).count(), 1, "cut at {cut}");
        }
        assert_eq!(records(&ring).count(), 2);
        assert_eq!(records(&[0xff; 64]).count(), 0);
        assert_eq!(records(&[]).count(), 0);
    }

    /// The 16-bit length of a chunk, big-endian in the file, is compared as a
    /// 32-bit number.
    #[test]
    fn a_number_is_found_in_the_order_and_width_the_file_has_it() {
        let ring = record(
            3,
            IS_INTEGER | CONSTANT_B,
            &0x1234u32.to_le_bytes(),
            &0x0800u32.to_le_bytes(),
        );
        let log = log(&ring);
        let spliced = |input: &[u8]| -> Vec<Vec<u8>> {
            log.splice_candidates(input)
                .into_iter()
                .map(|candidate| {
                    let mut child = input.to_vec();
                    child.splice(
                        candidate.offset..candidate.offset + candidate.original_len,
                        candidate.replacement,
                    );
                    child
                })
                .collect()
        };
        assert_eq!(spliced(&[9, 0x12, 0x34, 9]), [[9, 0x08, 0x00, 9]]);
        assert_eq!(spliced(&[9, 0x34, 0x12, 9]), [[9, 0x00, 0x08, 9]]);
        assert!(spliced(&[0x34, 0x12, 0, 0]).contains(&vec![0x00, 0x08, 0, 0]));
        assert!(spliced(&[0, 0, 0x12, 0x34]).contains(&vec![0, 0, 0x08, 0x00]));
        // No duplicates: a pair of single bytes has one form.
        let bytes = record(4, IS_INTEGER, b"a", b"b");
        assert_eq!(
            super::log(&[bytes.clone(), bytes].concat()).entries.len(),
            1
        );
    }
}
