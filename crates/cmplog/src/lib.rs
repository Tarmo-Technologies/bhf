// SPDX-License-Identifier: Apache-2.0

//! CmpLog / RedQueen-style comparison log: the comparisons a harness run
//! recorded (bhf's C driver and the runtrace shim write them as JSON lines,
//! see [`ingest_from_jsonl_log`]), and the splice candidates and dictionary
//! tokens the builtin engine derives from them. There is no feature to turn
//! on: the recording lives in the drivers and the shim, not in this crate.

pub mod ring;

/// Set in a [`CmpEntry::site_id`] whose record named no site (a log line
/// without `"s"`): the low bits are then only the record's position.
pub const UNKNOWN_SITE: u64 = 1 << 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmpEntry {
    /// Identifier of the comparison site (PC value or AST node id), or
    /// [`UNKNOWN_SITE`] plus the record's position when none was recorded.
    pub site_id: u64,
    pub operand_a: Vec<u8>,
    pub operand_b: Vec<u8>,
    pub kind: CmpKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpKind {
    /// `memcmp` / `Ada.Strings.Equals` etc. — full-buffer equality.
    BufferEquality,
    /// `strcmp` — NUL-terminated equality.
    CStringEquality,
    /// Integer comparison via `cmp` instruction.
    IntegerCompare,
    /// An integer comparison against a constant the compiler emitted: the
    /// driver's `"int"` record, whose `operand_a` is the constant
    /// (little-endian, at the comparison's width) and `operand_b` empty.
    IntegerConstant,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmpLog {
    pub entries: Vec<CmpEntry>,
}

impl CmpLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, entry: CmpEntry) {
        self.entries.push(entry);
    }

    /// Return every unique operand byte sequence observed across
    /// the recorded cmp entries. Useful for feeding the fuzz
    /// engine's `Dictionary::from_tokens` — every magic-byte
    /// comparison the target performed becomes a candidate
    /// dictionary insertion. Empty operands and exact duplicates
    /// are filtered. When some records name their site (the fuzz
    /// driver's), a record without one (the runtrace shim's, which can
    /// come from any process the target runs) adds no token.
    pub fn dictionary_tokens(&self) -> Vec<Vec<u8>> {
        use std::collections::HashSet;
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let sited = self
            .entries
            .iter()
            .any(|entry| entry.site_id & UNKNOWN_SITE == 0);
        for entry in self
            .entries
            .iter()
            .filter(|entry| !sited || entry.site_id & UNKNOWN_SITE == 0)
        {
            for operand in [&entry.operand_a, &entry.operand_b] {
                if operand.is_empty() {
                    continue;
                }
                if seen.insert(operand.clone()) {
                    out.push(operand.clone());
                }
            }
        }
        out
    }

    /// The operands that are comparison constants rather than input. At a
    /// site (the entries of one `site_id` and kind), a constant is an operand
    /// that met at least two distinct values, and more of them than any of
    /// those values met there: a constant is compared with input after input,
    /// while each input meets only the few constants it is checked against
    /// (one at a plain check, every entry of a keyword table at a lookup).
    /// When neither side has met more, neither counts. A token of `known`
    /// (the harness's mined dictionary) is kept with less evidence, but only
    /// where the records cannot show it to be the input: it is an operand of
    /// an entry with an [`UNKNOWN_SITE`] (the runtrace shim's, an older
    /// driver's, which cannot tell one site from another) or of an entry
    /// comparing a value with itself, or at some site it met at least as many
    /// distinct values as any value it met there. A known token that was only
    /// ever the side with fewer partners (the fuzzer spliced it into the
    /// input) is dropped.
    /// Strongest evidence first (most distinct values compared against);
    /// a token that is a one-byte edit of a token kept with more evidence is
    /// dropped. A fuzz run compares a constant with many mutated inputs, so
    /// every operand of every record ([`CmpLog::dictionary_tokens`]) is
    /// mostly input fragments.
    pub fn constant_operands(&self, known: &[Vec<u8>]) -> Vec<Vec<u8>> {
        use std::collections::{BTreeMap, BTreeSet};
        let kind_code = |kind: CmpKind| match kind {
            CmpKind::BufferEquality => 0u8,
            CmpKind::CStringEquality => 1,
            CmpKind::IntegerCompare => 2,
            CmpKind::IntegerConstant => 3,
        };
        // Per site, the distinct values each operand was compared with.
        type Partners<'a> = BTreeMap<&'a [u8], BTreeSet<&'a [u8]>>;
        let mut sites: BTreeMap<(u64, u8), Partners<'_>> = BTreeMap::new();
        let mut first_seen: BTreeMap<&[u8], usize> = BTreeMap::new();
        // Operands of entries that cannot tell the input from the constant.
        let mut ambiguous: BTreeSet<&[u8]> = BTreeSet::new();
        // The constants the driver named as such (`"int"` records).
        let mut named: BTreeSet<&[u8]> = BTreeSet::new();
        for (index, entry) in self.entries.iter().enumerate() {
            let (a, b) = (entry.operand_a.as_slice(), entry.operand_b.as_slice());
            if entry.kind == CmpKind::IntegerConstant {
                first_seen.entry(a).or_insert(index);
                named.insert(a);
                continue;
            }
            for operand in [a, b] {
                first_seen.entry(operand).or_insert(index);
            }
            // An input equal to the constant says nothing about which is which.
            if entry.site_id & UNKNOWN_SITE != 0 || a == b {
                ambiguous.insert(a);
                ambiguous.insert(b);
                continue;
            }
            let partners = sites
                .entry((entry.site_id, kind_code(entry.kind)))
                .or_default();
            partners.entry(a).or_default().insert(b);
            partners.entry(b).or_default().insert(a);
        }
        // Each constant with the number of distinct operands it met, and the
        // operands that, at some site, no partner out-met.
        let mut evidence: BTreeMap<&[u8], usize> = BTreeMap::new();
        let mut undominated: BTreeSet<&[u8]> = BTreeSet::new();
        for partners in sites.values() {
            for (value, met) in partners {
                let most_met_by_a_partner = met
                    .iter()
                    .map(|other| partners.get(other).map_or(0, BTreeSet::len))
                    .max()
                    .unwrap_or(0);
                if met.len() >= most_met_by_a_partner {
                    undominated.insert(*value);
                }
                if met.len() >= 2 && met.len() > most_met_by_a_partner {
                    let count = evidence.entry(*value).or_default();
                    *count = (*count).max(met.len());
                }
            }
        }
        for value in named {
            evidence.entry(value).or_insert(1);
        }
        let known: BTreeSet<&[u8]> = known.iter().map(Vec::as_slice).collect();
        for value in first_seen.keys() {
            if known.contains(value) && (ambiguous.contains(value) || undominated.contains(value)) {
                evidence.entry(*value).or_insert(1);
            }
        }
        let mut ranked: Vec<(&[u8], usize)> = evidence
            .iter()
            .map(|(value, count)| (*value, *count))
            .collect();
        ranked.retain(|(value, _)| !value.is_empty());
        ranked.sort_by_key(|(value, count)| {
            (
                std::cmp::Reverse(*count),
                first_seen.get(value).copied().unwrap_or(usize::MAX),
            )
        });
        let mut out: Vec<(Vec<u8>, usize)> = Vec::new();
        for (value, count) in ranked {
            let variant = out
                .iter()
                .any(|(kept, kept_count)| *kept_count > count && one_byte_edit(kept, value));
            if !variant && !out.iter().any(|(kept, _)| kept == value) {
                out.push((value.to_vec(), count));
            }
        }
        out.into_iter().map(|(value, _)| value).collect()
    }

    /// Extract candidate splices: for each entry, if `input`
    /// contains `operand_a` at some offset, yield a candidate
    /// mutation replacing that occurrence with `operand_b` (and
    /// vice versa). Used by the builtin engine's mutator to
    /// learn magic-byte expectations from runtime evidence.
    pub fn splice_candidates(&self, input: &[u8]) -> Vec<SpliceCandidate> {
        self.splice_candidate_iter(input).collect()
    }

    /// The constants of the driver's `"int"` records
    /// ([`CmpKind::IntegerConstant`]), little-endian as recorded.
    pub fn integer_constants(&self) -> Vec<&[u8]> {
        let mut out: Vec<&[u8]> = Vec::new();
        for entry in &self.entries {
            if entry.kind == CmpKind::IntegerConstant && !out.contains(&entry.operand_a.as_slice())
            {
                out.push(&entry.operand_a);
            }
        }
        out
    }

    /// Drop the entries that yield no splice into `input`: neither operand
    /// occurs in it, or the occurrence already holds the other operand. A
    /// loop counter compared on every iteration fills the log with such
    /// entries, and the mutator scans the input once per entry it keeps.
    pub fn retain_spliceable(&mut self, input: &[u8]) {
        self.entries.retain(|entry| {
            [
                (&entry.operand_a, &entry.operand_b),
                (&entry.operand_b, &entry.operand_a),
            ]
            .into_iter()
            .any(|(src, dst)| !src.is_empty() && src != dst && find_subslice(input, src).is_some())
        });
        // The log is kept with the input from here on. A capture fills a
        // few thousand entries and this keeps a handful: without giving the
        // rest back, every such log held on to room for all of them.
        self.entries.shrink_to_fit();
    }

    /// The candidates of `splice_candidates`, found lazily. An operand is
    /// taken at most once per `1/SPLICE_OFFSETS_PER_OPERAND` of the input,
    /// so a one-byte operand in a long run of that byte yields a bounded,
    /// spread set rather than one candidate per offset.
    pub fn splice_candidate_iter<'a>(
        &'a self,
        input: &'a [u8],
    ) -> impl Iterator<Item = SpliceCandidate> + 'a {
        self.splice_sites(input).map(|site| SpliceCandidate {
            site_id: site.site_id,
            offset: site.offset,
            replacement: site.replacement.to_vec(),
            original_len: site.original_len,
        })
    }

    /// The candidates of [`Self::splice_candidate_iter`], in its order, each
    /// borrowing its replacement from the log: a mutator that picks one of
    /// them copies no operand it does not use.
    pub fn splice_sites<'a>(
        &'a self,
        input: &'a [u8],
    ) -> impl Iterator<Item = SpliceSite<'a>> + 'a {
        self.splice_site_refs(input)
            .filter_map(|site| self.splice_site(site))
    }

    /// The candidates of [`Self::splice_sites`], in its order, each as its
    /// place in the log. [`Self::splice_site`] gives the candidate back.
    pub fn splice_site_refs<'a>(
        &'a self,
        input: &'a [u8],
    ) -> impl Iterator<Item = SpliceSiteRef> + 'a {
        (0..self.entries.len()).flat_map(move |entry| {
            [false, true]
                .into_iter()
                .flat_map(move |swapped| self.operand_site_refs(input, entry, swapped))
        })
    }

    /// The candidates of [`Self::splice_site_refs`] that one operand gives:
    /// entry `entry`'s `operand_a`, or its `operand_b` when `swapped`. None
    /// for an integer constant's entry or an empty operand. A caller that
    /// knows how many candidates each operand has finds any one of them by
    /// searching for that operand alone.
    pub fn operand_site_refs<'a>(
        &'a self,
        input: &'a [u8],
        entry: usize,
        swapped: bool,
    ) -> impl Iterator<Item = SpliceSiteRef> + 'a {
        let stride = (input.len() / SPLICE_OFFSETS_PER_OPERAND).max(1);
        let src: &[u8] = match self.entries.get(entry) {
            Some(found) if found.kind != CmpKind::IntegerConstant => {
                if swapped {
                    &found.operand_b
                } else {
                    &found.operand_a
                }
            }
            _ => &[],
        };
        let operand = OperandSearch::new(src);
        let mut search_from = 0usize;
        std::iter::from_fn(move || {
            let pos = operand.find(input.get(search_from..)?)?;
            let absolute = search_from + pos;
            search_from = (absolute / stride + 1) * stride;
            SpliceSiteRef::new(entry, swapped, absolute)
        })
    }

    /// The candidate `site` names, when this is the log it was found in.
    pub fn splice_site(&self, site: SpliceSiteRef) -> Option<SpliceSite<'_>> {
        let entry = self.entries.get(site.entry())?;
        let (src, dst) = if site.swapped() {
            (&entry.operand_b, &entry.operand_a)
        } else {
            (&entry.operand_a, &entry.operand_b)
        };
        Some(SpliceSite {
            site_id: entry.site_id,
            offset: site.offset as usize,
            replacement: dst.as_slice(),
            original_len: src.len(),
        })
    }
}

/// The most offsets `CmpLog::splice_candidate_iter` takes for one operand,
/// give or take one: an input shorter than twice this keeps every offset.
pub const SPLICE_OFFSETS_PER_OPERAND: usize = 32;

/// Whether `a` and `b` differ by exactly one byte substituted, inserted or
/// removed.
pub fn one_byte_edit(a: &[u8], b: &[u8]) -> bool {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    match long.len() - short.len() {
        0 => short.iter().zip(long).filter(|(x, y)| x != y).count() == 1,
        1 => {
            let prefix = short.iter().zip(long).take_while(|(x, y)| x == y).count();
            short[prefix..] == long[prefix + 1..]
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpliceCandidate {
    pub site_id: u64,
    pub offset: usize,
    pub replacement: Vec<u8>,
    pub original_len: usize,
}

/// A [`SpliceCandidate`] whose replacement is the log's own operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceSite<'a> {
    pub site_id: u64,
    pub offset: usize,
    pub replacement: &'a [u8],
    pub original_len: usize,
}

/// A [`SpliceSite`] as its place in the log it was found in: the entry, the
/// operand of it that the input holds (`operand_b` when `swapped`), and the
/// offset it holds it at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpliceSiteRef {
    /// The entry's index, shifted up one bit, and `swapped` in the low bit.
    entry_and_side: u32,
    offset: u32,
}

impl SpliceSiteRef {
    /// `None` for an entry index or an offset too large to hold, which no
    /// log or input bhf reads reaches.
    fn new(entry: usize, swapped: bool, offset: usize) -> Option<Self> {
        let entry = u32::try_from(entry)
            .ok()
            .filter(|entry| *entry <= u32::MAX >> 1)?;
        Some(Self {
            entry_and_side: entry << 1 | u32::from(swapped),
            offset: u32::try_from(offset).ok()?,
        })
    }

    fn entry(self) -> usize {
        (self.entry_and_side >> 1) as usize
    }

    fn swapped(self) -> bool {
        self.entry_and_side & 1 == 1
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CmpLogError {
    #[error("I/O error reading cmplog log: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid hex in cmplog operand")]
    BadHex,
}

/// Ingest a CmpLog from the JSONL audit log produced by the
/// runtrace_shim's `cmplog` hook. Each `{"e":"cmplog","k":...,
/// "a":"<hex>","b":"<hex>"}` event becomes one `CmpEntry`. The shim
/// keys every audit event by `"e"` (see
/// `bhf_runtrace_shim::jsonl::Builder`), so cmplog records are
/// matched on `"e" == "cmplog"`. Lines that aren't valid JSON or
/// don't carry the cmplog category are silently skipped.
pub fn ingest_from_jsonl_log(path: &std::path::Path) -> Result<CmpLog, CmpLogError> {
    let bytes = std::fs::read(path)?;
    let mut log = CmpLog::new();
    for (line_no, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_slice(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(category) = value.get("e").and_then(|v| v.as_str()) else {
            continue;
        };
        if category != "cmplog" {
            continue;
        }
        let kind = match value.get("k").and_then(|v| v.as_str()).unwrap_or("") {
            "strcmp" | "strncmp" => CmpKind::CStringEquality,
            "int" => CmpKind::IntegerConstant,
            _ => CmpKind::BufferEquality,
        };
        let a_hex = value.get("a").and_then(|v| v.as_str()).unwrap_or("");
        let b_hex = value.get("b").and_then(|v| v.as_str()).unwrap_or("");
        let operand_a = hex_decode(a_hex).ok_or(CmpLogError::BadHex)?;
        let operand_b = hex_decode(b_hex).ok_or(CmpLogError::BadHex)?;
        // `"s"` names the comparison's site; without it, the record's line.
        let site_id = match value.get("s").and_then(|v| v.as_str()) {
            Some(site) => {
                let mut hash = 0xcbf2_9ce4_8422_2325u64;
                for byte in site.bytes() {
                    hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
                }
                hash & !UNKNOWN_SITE
            }
            None => UNKNOWN_SITE | line_no as u64,
        };
        log.record(CmpEntry {
            site_id,
            operand_a,
            operand_b,
            kind,
        });
    }
    Ok(log)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for chunk in bytes.chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Where `needle` first occurs in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    OperandSearch::new(needle).find(haystack)
}

/// A search for one operand, set up once for the offsets it is looked for
/// from. The mutator looks for every operand of a log on every mutation of
/// the input it was captured for, so the search is `memchr`'s, not a
/// comparison per offset.
// One lives on the stack for the length of a scan: boxing the searcher to
// even the variants out would allocate for every operand.
#[allow(clippy::large_enum_variant)]
enum OperandSearch<'a> {
    /// An empty operand occurs nowhere.
    Empty,
    Byte(u8),
    Bytes(memchr::memmem::Finder<'a>),
}

impl<'a> OperandSearch<'a> {
    fn new(operand: &'a [u8]) -> Self {
        match operand {
            [] => Self::Empty,
            [byte] => Self::Byte(*byte),
            _ => Self::Bytes(memchr::memmem::Finder::new(operand)),
        }
    }

    fn find(&self, haystack: &[u8]) -> Option<usize> {
        match self {
            Self::Empty => None,
            Self::Byte(byte) => memchr::memchr(*byte, haystack),
            Self::Bytes(finder) => finder.find(haystack),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmplog_records_entries() {
        let mut log = CmpLog::new();
        log.record(CmpEntry {
            site_id: 1,
            operand_a: b"abcd".to_vec(),
            operand_b: b"MAGIC".to_vec(),
            kind: CmpKind::BufferEquality,
        });
        assert_eq!(log.entries.len(), 1);
    }

    #[test]
    fn splice_candidates_finds_operand_in_input() {
        let mut log = CmpLog::new();
        log.record(CmpEntry {
            site_id: 1,
            operand_a: b"abcd".to_vec(),
            operand_b: b"MAGIC".to_vec(),
            kind: CmpKind::BufferEquality,
        });
        let candidates = log.splice_candidates(b"xxabcdyy");
        assert!(!candidates.is_empty());
        let first = &candidates[0];
        assert_eq!(first.offset, 2);
        assert_eq!(first.replacement, b"MAGIC");
        assert_eq!(first.original_len, 4);
    }

    #[test]
    fn a_repeated_operand_yields_a_bounded_spread_of_offsets() {
        let mut log = CmpLog::new();
        log.record(CmpEntry {
            site_id: 1,
            operand_a: b"[".to_vec(),
            operand_b: b"{".to_vec(),
            kind: CmpKind::IntegerCompare,
        });
        let short = vec![b'['; 2 * SPLICE_OFFSETS_PER_OPERAND - 1];
        assert_eq!(log.splice_candidates(&short).len(), short.len());

        let input = vec![b'['; 1 << 20];
        let offsets: Vec<usize> = log
            .splice_candidates(&input)
            .iter()
            .map(|c| c.offset)
            .collect();
        assert_eq!(offsets.len(), SPLICE_OFFSETS_PER_OPERAND);
        assert_eq!(offsets[0], 0);
        assert!(offsets
            .windows(2)
            .all(|w| w[1] - w[0] == input.len() / SPLICE_OFFSETS_PER_OPERAND));
    }

    #[test]
    fn retain_spliceable_keeps_only_entries_that_splice_into_the_input() {
        let mut log = CmpLog::new();
        for (a, b) in [
            (&b"ab"[..], &b"zz"[..]),
            (b"\x07\x00\x00\x00", b"\x09\x00\x00\x00"),
            (b"zz", b"ab"),
            (b"ab", b"ab"),
        ] {
            log.record(CmpEntry {
                site_id: 1,
                operand_a: a.to_vec(),
                operand_b: b.to_vec(),
                kind: CmpKind::IntegerCompare,
            });
        }
        log.retain_spliceable(b"xxabyy");
        let kept: Vec<(&[u8], &[u8])> = log
            .entries
            .iter()
            .map(|e| (e.operand_a.as_slice(), e.operand_b.as_slice()))
            .collect();
        assert_eq!(kept, [(&b"ab"[..], &b"zz"[..]), (b"zz", b"ab")]);
    }

    #[test]
    fn splice_candidates_handles_bidirectional() {
        let mut log = CmpLog::new();
        log.record(CmpEntry {
            site_id: 1,
            operand_a: b"in".to_vec(),
            operand_b: b"out".to_vec(),
            kind: CmpKind::CStringEquality,
        });
        let candidates = log.splice_candidates(b"out-of-bounds");
        assert!(candidates.iter().any(|c| c.replacement == b"in"));
    }

    #[test]
    fn ingest_from_jsonl_log_parses_cmplog_events() {
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!(
            "bhf-cmplog-ingest-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        // Real audit-log format: the runtrace shim emits every event (incl.
        // cmplog) keyed by "e" (see bhf_runtrace_shim::jsonl::Builder),
        // NOT "c". Ingest must match what the shim actually produces.
        let jsonl = b"\
{\"e\":\"getenv\",\"n\":\"FOO\"}\n\
{\"e\":\"cmplog\",\"k\":\"memcmp\",\"a\":\"6162\",\"b\":\"4d41\"}\n\
not-json-just-noise\n\
{\"e\":\"cmplog\",\"k\":\"strcmp\",\"a\":\"68656c6c6f\",\"b\":\"776f726c64\"}\n\
";
        std::fs::write(&log_path, jsonl).unwrap();
        let log = ingest_from_jsonl_log(&log_path).unwrap();
        assert_eq!(log.entries.len(), 2);
        assert_eq!(log.entries[0].operand_a, b"ab");
        assert_eq!(log.entries[0].operand_b, b"MA");
        assert_eq!(log.entries[0].kind, CmpKind::BufferEquality);
        assert_eq!(log.entries[1].operand_a, b"hello");
        assert_eq!(log.entries[1].operand_b, b"world");
        assert_eq!(log.entries[1].kind, CmpKind::CStringEquality);
    }

    /// The driver's `"int"` record names an integer comparison's constant
    /// (#221): one record is enough to make it a constant, beside string
    /// constants that need the evidence of the values they met, and it is
    /// never spliced, having no compared value to find in an input.
    #[test]
    fn an_int_record_names_its_constant() {
        let dir = tempfile::Builder::new().prefix("bhf-").tempdir().unwrap();
        let log_path = dir.path().join("cmplog.jsonl");
        std::fs::write(
            &log_path,
            "{\"e\":\"cmplog\",\"k\":\"int\",\"s\":\"00000010.00000020\",\"a\":\"5b3e0f69\",\"b\":\"\"}\n\
             {\"e\":\"cmplog\",\"k\":\"memcmp\",\"s\":\"00000030.00000020\",\"a\":\"7878\",\"b\":\"4b455931\"}\n\
             {\"e\":\"cmplog\",\"k\":\"memcmp\",\"s\":\"00000030.00000020\",\"a\":\"7979\",\"b\":\"4b455931\"}\n\
             {\"e\":\"cmplog\",\"k\":\"memcmp\",\"s\":\"00000040.00000020\",\"a\":\"7a7a\",\"b\":\"4e4f5045\"}\n",
        )
        .unwrap();
        let log = ingest_from_jsonl_log(&log_path).unwrap();
        assert_eq!(log.entries[0].kind, CmpKind::IntegerConstant);
        assert_eq!(log.entries[0].operand_a, [0x5b, 0x3e, 0x0f, 0x69]);
        assert!(log.entries[0].operand_b.is_empty());
        assert_eq!(log.integer_constants(), [&[0x5b, 0x3e, 0x0f, 0x69][..]]);
        assert_eq!(
            log.constant_operands(&[]),
            [b"KEY1".to_vec(), vec![0x5b, 0x3e, 0x0f, 0x69]],
            "the string met two values; the integer is named; NOPE met one"
        );
        let offsets: Vec<usize> = log
            .splice_candidates(&[0x5b, 0x3e, 0x0f, 0x69, b'x', b'x'])
            .iter()
            .map(|candidate| candidate.offset)
            .collect();
        assert_eq!(offsets, [4], "only the string's operand is spliced");
    }

    #[test]
    fn dictionary_tokens_deduplicates_operands() {
        let mut log = CmpLog::new();
        log.record(CmpEntry {
            site_id: 1,
            operand_a: b"MAGIC".to_vec(),
            operand_b: b"hello".to_vec(),
            kind: CmpKind::BufferEquality,
        });
        log.record(CmpEntry {
            site_id: 2,
            operand_a: b"MAGIC".to_vec(), // duplicate
            operand_b: b"world".to_vec(),
            kind: CmpKind::CStringEquality,
        });
        log.record(CmpEntry {
            site_id: 3,
            operand_a: b"".to_vec(), // empty skipped
            operand_b: b"hello".to_vec(),
            kind: CmpKind::BufferEquality,
        });
        let tokens = log.dictionary_tokens();
        assert_eq!(tokens.len(), 3); // MAGIC, hello, world
        assert!(tokens.iter().any(|t| t.as_slice() == b"MAGIC"));
        assert!(tokens.iter().any(|t| t.as_slice() == b"hello"));
        assert!(tokens.iter().any(|t| t.as_slice() == b"world"));
        assert!(!tokens.iter().any(|t| t.is_empty()));
    }

    fn entry(site_id: u64, a: &[u8], b: &[u8]) -> CmpEntry {
        CmpEntry {
            site_id,
            operand_a: a.to_vec(),
            operand_b: b.to_vec(),
            kind: CmpKind::BufferEquality,
        }
    }

    /// At a comparison whose one side varies with the input while the other
    /// stays the same, only the side that stays the same is a constant; the
    /// mutated inputs it was compared against are not.
    #[test]
    fn dictionary_tokens_leave_out_site_less_records_beside_sited_ones() {
        let entry = |site_id, a: &[u8], b: &[u8]| CmpEntry {
            site_id,
            operand_a: a.to_vec(),
            operand_b: b.to_vec(),
            kind: CmpKind::CStringEquality,
        };
        let mut log = CmpLog::new();
        log.record(entry(UNKNOWN_SITE | 1, b"case", b"esac"));
        assert_eq!(
            log.dictionary_tokens(),
            vec![b"case".to_vec(), b"esac".to_vec()]
        );
        log.record(entry(7, b"input", b"MAGIC"));
        assert_eq!(
            log.dictionary_tokens(),
            vec![b"input".to_vec(), b"MAGIC".to_vec()]
        );
    }

    #[test]
    fn constant_operands_keep_the_side_that_stays_the_same() {
        let mut log = CmpLog::new();
        for a in [&b"ab12"[..], b"~~~~", b"\x91EY1", b"K\xe5Y1", b"KEY0"] {
            log.record(entry(0x10, a, b"KEY1"));
        }
        // The same pair again (another process wrote it) is one observation.
        log.record(entry(0x10, b"~~~~", b"KEY1"));
        assert_eq!(log.constant_operands(&[]), vec![b"KEY1".to_vec()]);
    }

    /// A comparison seen once says nothing on its own: an operand is kept
    /// only when it is a constant elsewhere or a known dictionary token, and
    /// a one-byte variant of a kept token is dropped.
    #[test]
    fn single_records_need_corroboration_and_variants_are_dropped() {
        let mut log = CmpLog::new();
        log.record(entry(0x10, b"abcd", b"WIDG"));
        log.record(entry(0x10, b"abce", b"WIDG"));
        log.record(entry(0x20, b"WIDG", b"zzzz"));
        log.record(entry(0x30, b"qqqq", b"HDR1"));
        log.record(entry(0x40, b"WIDH", b"rrrr"));
        let tokens = log.constant_operands(&[b"HDR1".to_vec()]);
        assert_eq!(tokens, vec![b"WIDG".to_vec(), b"HDR1".to_vec()]);
    }

    /// One site compares the input with each entry of a keyword table: every
    /// input meets every keyword, so meeting several values does not make an
    /// operand a constant. A keyword is one once it has met more distinct
    /// inputs than any of those inputs met keywords; until then neither side
    /// is.
    #[test]
    fn a_keyword_table_keeps_the_keywords_not_the_inputs() {
        let keywords = [&b"GET"[..], b"POST", b"PUT"];
        let mut log = CmpLog::new();
        for input in [&b"GXT"[..], b"P\x01ST", b"zzzz"] {
            for keyword in keywords {
                log.record(entry(0x10, input, keyword));
            }
        }
        assert_eq!(log.constant_operands(&[]), Vec::<Vec<u8>>::new());
        for input in [&b"abc"[..], b"qq", b"GEU\xff"] {
            for keyword in keywords {
                log.record(entry(0x10, input, keyword));
            }
        }
        assert_eq!(
            log.constant_operands(&[]),
            keywords.map(<[u8]>::to_vec).to_vec()
        );
        // The input happening to equal a keyword says nothing either way.
        log.record(entry(0x10, b"PUT", b"PUT"));
        assert_eq!(
            log.constant_operands(&[]),
            keywords.map(<[u8]>::to_vec).to_vec()
        );
    }

    /// Records without a site (the runtrace shim's, an older driver's) cannot
    /// tell one comparison from another: whatever the operands met, they only
    /// confirm tokens the mined dictionary lists.
    #[test]
    fn a_known_token_compared_only_as_the_input_is_not_kept() {
        let mut log = CmpLog::new();
        for input in [&b"MAGC"[..], b"4096", b"zz", b"\x02"] {
            log.record(entry(0x10, input, b"encoding=utf8"));
        }
        let known = [
            b"MAGC".to_vec(),
            b"4096".to_vec(),
            b"\x02".to_vec(),
            b"encoding=utf8".to_vec(),
        ];
        assert_eq!(
            log.constant_operands(&known),
            vec![b"encoding=utf8".to_vec()]
        );
    }

    #[test]
    fn a_known_token_that_is_a_constant_somewhere_is_kept_once() {
        let mut log = CmpLog::new();
        // The constant of the check at 0x10 ...
        log.record(entry(0x10, b"aaaa", b"KEY1"));
        log.record(entry(0x10, b"bbbb", b"KEY1"));
        // ... is the input of the lookup at 0x20.
        for input in [&b"KEY1"[..], b"cccc", b"dddd"] {
            log.record(entry(0x20, input, b"LIST"));
        }
        // An input equal to the constant cannot tell which side is which.
        log.record(entry(0x30, b"SAME", b"SAME"));
        let known = [b"KEY1".to_vec(), b"SAME".to_vec(), b"cccc".to_vec()];
        assert_eq!(
            log.constant_operands(&known),
            vec![b"LIST".to_vec(), b"KEY1".to_vec(), b"SAME".to_vec()]
        );
    }

    #[test]
    fn records_without_a_site_only_confirm_known_tokens() {
        let mut log = CmpLog::new();
        let mut index = 0u64;
        let mut unsited = |log: &mut CmpLog, a: &[u8], b: &[u8]| {
            log.record(entry(UNKNOWN_SITE | index, a, b));
            index += 1;
        };
        for input in [&b"abcd"[..], b"qrst"] {
            for constant in [&b"WIDG"[..], b"HDR1"] {
                unsited(&mut log, input, constant);
            }
        }
        for input in [&b"one1"[..], b"two2", b"six6", b"ten0"] {
            unsited(&mut log, input, b"KEEP");
        }
        assert_eq!(log.constant_operands(&[]), Vec::<Vec<u8>>::new());
        assert_eq!(
            log.constant_operands(&[b"HDR1".to_vec(), b"KEEP".to_vec(), b"ABSENT".to_vec()]),
            vec![b"HDR1".to_vec(), b"KEEP".to_vec()]
        );
    }

    /// The driver names each record's site; the ingested entries carry it.
    #[test]
    fn ingest_reads_the_recorded_site() {
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!(
            "bhf-cmplog-site-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("records.jsonl");
        std::fs::write(
            &log_path,
            "{\"e\":\"cmplog\",\"k\":\"memcmp\",\"s\":\"00001a2b.00003c4d\",\"a\":\"6162\",\"b\":\"4d41\"}\n\
             {\"e\":\"cmplog\",\"k\":\"memcmp\",\"s\":\"00001a2b.00003c4d\",\"a\":\"6163\",\"b\":\"4d41\"}\n\
             {\"e\":\"cmplog\",\"k\":\"memcmp\",\"a\":\"6164\",\"b\":\"4d41\"}\n",
        )
        .unwrap();
        let log = ingest_from_jsonl_log(&log_path).unwrap();
        assert_eq!(log.entries[0].site_id, log.entries[1].site_id);
        assert_eq!(log.entries[0].site_id & UNKNOWN_SITE, 0);
        assert_ne!(log.entries[2].site_id & UNKNOWN_SITE, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_byte_edits_are_substitutions_insertions_and_removals() {
        assert!(one_byte_edit(b"KEY1", b"KEY2"));
        assert!(one_byte_edit(b"KEY1", b"KEY"));
        assert!(one_byte_edit(b"KY1", b"KEY1"));
        assert!(!one_byte_edit(b"KEY1", b"KEY1"));
        assert!(!one_byte_edit(b"KEY1", b"KXY2"));
        assert!(!one_byte_edit(b"KEY1", b"KE"));
    }

    #[test]
    fn ingest_skips_unrelated_categories() {
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!(
            "bhf-cmplog-other-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.jsonl");
        std::fs::write(
            &log_path,
            b"{\"c\":\"getenv\",\"n\":\"X\"}\n{\"c\":\"connect\",\"e\":\"x\"}\n",
        )
        .unwrap();
        let log = ingest_from_jsonl_log(&log_path).unwrap();
        assert!(log.entries.is_empty());
    }
}
