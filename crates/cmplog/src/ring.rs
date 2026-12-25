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

/// The longest operand a fixed-size record holds.
pub const FIXED_OPERAND: usize = 32;
/// The size of a fixed-size record.
pub const FIXED_RECORD: usize = 2 + 2 * FIXED_OPERAND;

/// The fixed-size records in `bytes`, as an older driver, the copies of it in
/// the harness templates and the Java agent write them:
/// `[u8 len_a][u8 len_b][a; FIXED_OPERAND][b; FIXED_OPERAND]`. They name no
/// site and no constant, nor whether numbers or buffers were compared: two
/// operands as wide as a number are taken for one.
pub fn fixed_records(bytes: &[u8]) -> impl Iterator<Item = Record<'_>> {
    bytes.as_chunks::<FIXED_RECORD>().0.iter().map(|record| {
        let (a, b) = record[2..].split_at(FIXED_OPERAND);
        let a = &a[..usize::from(record[0]).min(FIXED_OPERAND)];
        let b = &b[..usize::from(record[1]).min(FIXED_OPERAND)];
        Record {
            site: 0,
            integer: a.len() == b.len() && matches!(a.len(), 1 | 2 | 4 | 8),
            constant_a: false,
            constant_b: false,
            a,
            b,
        }
    })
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

    #[test]
    fn fixed_size_records_are_read_by_their_own_lengths() {
        let fixed = |a: &[u8], b: &[u8]| {
            let mut record = vec![a.len() as u8, b.len() as u8];
            record.extend_from_slice(a);
            record.resize(2 + FIXED_OPERAND, 0xee);
            record.extend_from_slice(b);
            record.resize(FIXED_RECORD, 0xee);
            record
        };
        let mut ring = fixed(&[1, 2, 3, 4], &[5, 6, 7, 8]);
        ring.extend(fixed(b"get", b"subscribe"));
        ring.extend(fixed(b"", b""));
        // Cut short by the end of the file.
        ring.extend(&fixed(b"x", b"y")[..FIXED_RECORD - 1]);
        let read: Vec<Record<'_>> = fixed_records(&ring).collect();
        assert_eq!(read.len(), 3);
        assert!(read[0].integer);
        assert_eq!(
            (read[0].a, read[0].b),
            (&[1, 2, 3, 4][..], &[5, 6, 7, 8][..])
        );
        assert!(!read[1].integer);
        assert_eq!((read[1].a, read[1].b), (&b"get"[..], &b"subscribe"[..]));
        // A length past the operand's room, from a target that wrote there.
        let mut broken = fixed(b"a", b"b");
        broken[0] = 0xff;
        assert_eq!(
            fixed_records(&broken).next().map(|r| r.a.len()),
            Some(FIXED_OPERAND)
        );
    }
}
