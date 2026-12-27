// SPDX-License-Identifier: Apache-2.0

//! Which edge-coverage instrumentation a harness binary carries, read from the
//! binary itself.
//!
//! Every lane that feeds bhf's shared edge map (`BHF_COV_SHM`) fills the same
//! bitmap, but not with the same instrumentation: clang's
//! `-fsanitize-coverage=inline-8bit-counters` counts each edge in a byte of the
//! target's own memory, which the driver folds into the map after every input,
//! and its `trace-pc-guard` numbers each edge through a guard array; GCC's
//! `trace-pc` has no guards and calls the driver's guard-less
//! `__sanitizer_cov_trace_pc` hook, and the Go lane folds the counters into the
//! map that the Go compiler adds for a fuzzer, or those of `-cover`. The kind is
//! told from what the linked binary was compiled with, so a label never names an
//! instrumentation the build did not use:
//!
//! * a `__sancov_cntrs` section (ELF, Mach-O) holds clang's counters:
//!   `inline-8bit-counters`;
//! * a `__sancov_guards` section (ELF, Mach-O) or a `.SCOVP` section (COFF)
//!   holds clang's guards: `trace-pc-guard`;
//! * a `.go.fuzzcntrs` (ELF) or `__go_fuzzcntrs` (Mach-O) section holds the
//!   counters of `go build -gcflags=-d=libfuzzer`, and in a COFF binary two symbols
//!   have their bounds;
//! * any other Go binary (`.gopclntab` / `.go.buildinfo`) uses those of
//!   `go build -cover`;
//! * otherwise a translation unit whose recorded compiler command line (GCC's
//!   `DW_AT_producer`, `GNU C17 13.3.0 ... -fsanitize-coverage=trace-pc,...`,
//!   in `.debug_str` or inline in `.debug_info`) selects `trace-pc` was built
//!   with it. bhf's driver defines the hook in every build, so the hook's
//!   symbol alone says nothing.
//!
//! Anything else (a launcher script, a stripped binary, compressed debug
//! sections, a build without coverage) is not identified.
//!
//! The sections with an entry for each edge also say how many the binary has
//! ([`edge_count`]), which the edge map must have room for.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The instrumentation that fills a harness's edge map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoverageInstrumentation {
    /// clang's `-fsanitize-coverage=inline-8bit-counters`.
    Inline8BitCounters,
    /// clang's `-fsanitize-coverage=trace-pc-guard`.
    TracePcGuard,
    /// GCC's (or clang's) guard-less `-fsanitize-coverage=trace-pc`.
    TracePc,
    /// Go's counters for a fuzzer (`-d=libfuzzer`), a byte for each edge.
    GoCounters,
    /// Go's `-cover` counters, folded into the map by the Go harness.
    GoCover,
}

impl CoverageInstrumentation {
    /// The label `run.json`, `finding.json` and the reports use.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Inline8BitCounters => "sancov-inline-8bit-counters",
            Self::TracePcGuard => "sancov-trace-pc-guard",
            Self::TracePc => "sancov-trace-pc",
            Self::GoCounters => "go-counters",
            Self::GoCover => "go-cover",
        }
    }
}

/// Label for an edge map whose writer the harness binary does not identify.
pub(crate) const UNIDENTIFIED_EDGE_MAP: &str = "edge-bitmap";

/// The most of one section read.
const MAX_SECTION: u64 = 256 * 1024 * 1024;
/// The most section headers read.
const MAX_SECTIONS: usize = 65_535;
/// ELF `SHF_COMPRESSED`: the section holds compressed data.
const SHF_COMPRESSED: u64 = 0x800;
/// ELF `SHT_NOBITS`: the section has no bytes in the file.
const SHT_NOBITS: u32 = 8;

/// The coverage instrumentation of the binary at `path`, or `None` when it is
/// not a binary or carries none this recognises.
pub(crate) fn of_binary(path: &Path) -> Option<CoverageInstrumentation> {
    let mut file = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    match &magic {
        b"\x7fELF" => elf(&mut file),
        [b'M', b'Z', _, _] => pe(&mut file),
        _ => macho_edges(&mut file, magic)?.kind(),
    }
}

/// How many edges the instrumentation of the binary at `path` numbers: one for
/// each guard and each inline counter it holds. `None` for a file that is neither
/// an ELF or Mach-O binary nor one for Windows with Go's counters. The libraries it
/// loads have edges of their own, which are not in the count.
pub(crate) fn edge_count(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).ok()?;
    let edges = match &magic {
        b"\x7fELF" => EdgeTables::of_elf(&elf_sections(&mut file)?),
        [b'M', b'Z', _, _] => EdgeTables {
            go_counters: pe_go_counters(&mut file)?,
            ..EdgeTables::default()
        },
        _ => macho_edges(&mut file, magic)?,
    };
    Some(
        edges
            .guards
            .saturating_add(edges.counters)
            .saturating_add(edges.go_counters),
    )
}

/// The edges a binary's own tables hold.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct EdgeTables {
    /// `__sancov_guards`: `trace-pc-guard`'s four bytes for an edge.
    guards: u64,
    /// `__sancov_cntrs`: an inline counter's byte for an edge.
    counters: u64,
    /// `.go.fuzzcntrs`: the Go compiler's byte for an edge.
    go_counters: u64,
}

impl EdgeTables {
    fn add(&mut self, section: &[u8], size: u64) {
        match section {
            b"__sancov_guards" => self.guards = self.guards.saturating_add(size / 4),
            b"__sancov_cntrs" => self.counters = self.counters.saturating_add(size),
            b".go.fuzzcntrs" | b"__go_fuzzcntrs" => {
                self.go_counters = self.go_counters.saturating_add(size);
            }
            _ => {}
        }
    }

    fn of_elf(sections: &[ElfSection]) -> Self {
        let mut edges = Self::default();
        for section in sections {
            edges.add(&section.name, section.size);
        }
        edges
    }

    /// The instrumentation of most of the edges: a harness can be linked with
    /// a project's archive that was built with the other.
    fn kind(self) -> Option<CoverageInstrumentation> {
        match (self.guards, self.counters) {
            (0, 0) if self.go_counters > 0 => Some(CoverageInstrumentation::GoCounters),
            (0, 0) => None,
            (guards, counters) if counters >= guards => {
                Some(CoverageInstrumentation::Inline8BitCounters)
            }
            _ => Some(CoverageInstrumentation::TracePcGuard),
        }
    }
}

/// The bytes between the two symbols that Go's linker puts around the counters. A
/// program for Windows has these in no section of their own, but is not stripped.
fn pe_go_counters(file: &mut File) -> Option<u64> {
    const SYMBOL: usize = 18;
    let endian = Endian { big: false };
    let dos = read_at(file, 0, 64)?;
    let header = read_at(file, u64::from(endian.u32(&dos, 0x3c)?), 24)?;
    let symbols_at = u64::from(endian.u32(&header, 12)?);
    if &header[..4] != b"PE\0\0" || symbols_at == 0 {
        return None;
    }
    let len = u64::from(endian.u32(&header, 16)?) * SYMBOL as u64;
    let bounded = |len: u64| usize::try_from(len.min(MAX_SECTION)).ok();
    let symbols = read_at(file, symbols_at, bounded(len)?)?;
    // The names that are longer than eight bytes, behind the size of them all.
    let names_at = symbols_at + len;
    let size = u64::from(endian.u32(&read_at(file, names_at, 4)?, 0)?);
    let names = read_at(file, names_at, bounded(size)?)?;
    let value_of = |name: &[u8]| {
        let (symbols, _) = symbols.as_chunks::<SYMBOL>();
        let mut symbols = symbols.iter().map(<[u8; SYMBOL]>::as_slice);
        let symbol = symbols.find(|symbol| {
            let long = endian.u32(symbol, 0) == Some(0);
            let at = endian.u32(symbol, 4).filter(|_| long);
            at.and_then(|at| names.get(at as usize..))
                .is_some_and(|rest| rest.starts_with(name))
        })?;
        endian.u32(symbol, 8)
    };
    let begin = value_of(b"internal/fuzz._counters\0")?;
    let end = value_of(b"internal/fuzz._ecounters\0")?;
    Some(u64::from(end.checked_sub(begin)?))
}

fn read_at(file: &mut File, offset: u64, len: usize) -> Option<Vec<u8>> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0u8; len];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
        Some(if self.big {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if self.big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
    }

    fn u64(self, bytes: &[u8], at: usize) -> Option<u64> {
        let raw: [u8; 8] = bytes.get(at..at + 8)?.try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(raw)
        } else {
            u64::from_le_bytes(raw)
        })
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// Whether `section` (a debug-information section's bytes) holds a recorded
/// compiler command line whose `-fsanitize-coverage=` list selects
/// `trace-pc`: a NUL-terminated producer string naming GCC (`GNU ...`) or
/// clang, with the option as one of its words.
fn records_trace_pc(section: &[u8]) -> bool {
    const OPTION: &[u8] = b"-fsanitize-coverage=";
    let mut from = 0;
    while let Some(found) = find(&section[from..], OPTION) {
        let at = from + found;
        let string_start = section[..at]
            .iter()
            .rposition(|byte| *byte == 0)
            .map_or(0, |nul| nul + 1);
        let value_start = at + OPTION.len();
        let value_end = section[value_start..]
            .iter()
            .position(|byte| matches!(byte, 0 | b' ' | b'\t' | b'\n'))
            .map_or(section.len(), |end| value_start + end);
        let producer = &section[string_start..at];
        let word = at > 0 && section[at - 1] == b' ';
        if word
            && (contains(producer, b"GNU ") || contains(producer, b"clang version"))
            && section[value_start..value_end]
                .split(|byte| *byte == b',')
                .any(|kind| kind == b"trace-pc")
        {
            return true;
        }
        from = value_end.max(at + 1);
    }
    false
}

/// A section of an ELF file.
struct ElfSection {
    name: Vec<u8>,
    /// Whether the file holds its bytes as they are.
    readable: bool,
    offset: u64,
    size: u64,
}

fn elf_sections(file: &mut File) -> Option<Vec<ElfSection>> {
    let header = read_at(file, 0, 64)?;
    let wide = match header[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let endian = Endian {
        big: match header[5] {
            1 => false,
            2 => true,
            _ => return None,
        },
    };
    let (shoff, shentsize, shnum, shstrndx) = if wide {
        (
            endian.u64(&header, 0x28)?,
            endian.u16(&header, 0x3a)?,
            endian.u16(&header, 0x3c)?,
            endian.u16(&header, 0x3e)?,
        )
    } else {
        (
            u64::from(endian.u32(&header, 0x20)?),
            endian.u16(&header, 0x2e)?,
            endian.u16(&header, 0x30)?,
            endian.u16(&header, 0x32)?,
        )
    };
    let entry = usize::from(shentsize);
    let count = usize::from(shnum).min(MAX_SECTIONS);
    if shoff == 0 || count == 0 || entry < if wide { 64 } else { 40 } {
        return None;
    }
    let table = read_at(file, shoff, count.checked_mul(entry)?)?;
    // (name offset, type, flags, file offset, size) of each section.
    let headers: Vec<(u32, u32, u64, u64, u64)> = (0..count)
        .filter_map(|index| {
            let at = index * entry;
            let name = endian.u32(&table, at)?;
            let kind = endian.u32(&table, at + 4)?;
            let (flags, offset, size) = if wide {
                (
                    endian.u64(&table, at + 0x08)?,
                    endian.u64(&table, at + 0x18)?,
                    endian.u64(&table, at + 0x20)?,
                )
            } else {
                (
                    u64::from(endian.u32(&table, at + 0x08)?),
                    u64::from(endian.u32(&table, at + 0x10)?),
                    u64::from(endian.u32(&table, at + 0x14)?),
                )
            };
            Some((name, kind, flags, offset, size))
        })
        .collect();
    let (_, _, _, names_offset, names_size) = *headers.get(usize::from(shstrndx))?;
    let names = read_at(
        file,
        names_offset,
        usize::try_from(names_size.min(MAX_SECTION)).ok()?,
    )?;
    let name_of = |offset: u32| -> &[u8] {
        let start = offset as usize;
        let rest = names.get(start..).unwrap_or_default();
        &rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())]
    };
    Some(
        headers
            .iter()
            .map(|(name, kind, flags, offset, size)| ElfSection {
                name: name_of(*name).to_vec(),
                readable: *kind != SHT_NOBITS && flags & SHF_COMPRESSED == 0,
                offset: *offset,
                size: *size,
            })
            .collect(),
    )
}

fn elf(file: &mut File) -> Option<CoverageInstrumentation> {
    let sections = elf_sections(file)?;
    if let Some(kind) = EdgeTables::of_elf(&sections).kind() {
        return Some(kind);
    }
    let (mut strings, mut info) = (Vec::new(), Vec::new());
    for section in &sections {
        match section.name.as_slice() {
            b".go.buildinfo" => return go_build(file, section.offset, section.size),
            b".debug_str" if section.readable => strings.push((section.offset, section.size)),
            b".debug_info" if section.readable => info.push((section.offset, section.size)),
            _ => {}
        }
    }
    // GCC keeps an ELF producer in the merged string section; only without
    // one is it inline in `.debug_info`, the larger section.
    traced_debug_sections(file, if strings.is_empty() { &info } else { &strings })
}

/// The tag that a Go harness is built with when it has the counters of a fuzzer, and
/// the one when it has the blocks of `-cover`. Go writes the tags of a build into the
/// binary, and nothing of `-cover` or of the flags of its compiler for a dependency.
pub(crate) const GO_COUNTERS_TAG: &str = "bhf_counters";
pub(crate) const GO_BLOCKS_TAG: &str = "bhf_blocks";

/// The coverage of a harness that Go built, by the tag in what Go says of the build
/// at `offset`.
fn go_build(file: &mut File, offset: u64, size: u64) -> Option<CoverageInstrumentation> {
    /// Where the linker puts it when it has no section of its own: Go looks no further.
    const START_OF_DATA: u64 = 1024 * 1024;
    let bytes = read_at(file, offset, size.min(START_OF_DATA) as usize)?;
    let info = &bytes[find(&bytes, b"\xff Go buildinf:")?..];
    let with = |tag: &str| contains(info, format!("-tags={tag}\n").as_bytes());
    if with(GO_COUNTERS_TAG) {
        Some(CoverageInstrumentation::GoCounters)
    } else {
        with(GO_BLOCKS_TAG).then_some(CoverageInstrumentation::GoCover)
    }
}

/// `TracePc` when one of the debug sections at (file offset, size) records a
/// `trace-pc` compile ([`records_trace_pc`]).
fn traced_debug_sections(
    file: &mut File,
    sections: &[(u64, u64)],
) -> Option<CoverageInstrumentation> {
    sections
        .iter()
        .any(|&(offset, size)| {
            usize::try_from(size.min(MAX_SECTION))
                .ok()
                .and_then(|size| read_at(file, offset, size))
                .is_some_and(|bytes| records_trace_pc(&bytes))
        })
        .then_some(CoverageInstrumentation::TracePc)
}

fn pe(file: &mut File) -> Option<CoverageInstrumentation> {
    let endian = Endian { big: false };
    let dos = read_at(file, 0, 64)?;
    let pe_offset = u64::from(endian.u32(&dos, 0x3c)?);
    let coff = read_at(file, pe_offset, 24)?;
    if &coff[..4] != b"PE\0\0" {
        return None;
    }
    let sections = usize::from(endian.u16(&coff, 6)?);
    let symbol_table = u64::from(endian.u32(&coff, 12)?);
    let symbols = u64::from(endian.u32(&coff, 16)?);
    let optional = u64::from(endian.u16(&coff, 20)?);
    let table = read_at(file, pe_offset + 24 + optional, sections.checked_mul(40)?)?;
    // MinGW's long section names (`.debug_str`) are `/<offset>` into the
    // COFF string table that follows the symbol table.
    let strings = (symbol_table != 0)
        .then(|| {
            let at = symbol_table.checked_add(symbols.checked_mul(18)?)?;
            let size = u64::from(endian.u32(&read_at(file, at, 4)?, 0)?);
            read_at(file, at, usize::try_from(size.min(MAX_SECTION)).ok()?)
        })
        .flatten()
        .unwrap_or_default();
    let mut debug = Vec::new();
    let mut data = None;
    for index in 0..sections {
        let header = &table[index * 40..index * 40 + 40];
        let short = &header[..8];
        let short = &short[..short.iter().position(|b| *b == 0).unwrap_or(8)];
        let name = match short.strip_prefix(b"/") {
            Some(digits) => {
                let offset: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
                let rest = strings.get(offset..).unwrap_or_default();
                &rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())]
            }
            None => short,
        };
        if name.starts_with(b".SCOVP") {
            return Some(CoverageInstrumentation::TracePcGuard);
        }
        // A PE has no mergeable strings, so GCC writes a producer inline in
        // `.debug_info`: both sections are read.
        let size = u64::from(endian.u32(header, 16)?);
        let offset = u64::from(endian.u32(header, 20)?);
        if matches!(name, b".debug_str" | b".debug_info") {
            debug.push((offset, size));
        } else if name == b".data" {
            data = Some((offset, size));
        }
    }
    if let Some(kind) = data.and_then(|(offset, size)| go_build(file, offset, size)) {
        return Some(kind);
    }
    traced_debug_sections(file, &debug)
}

/// The edge tables of the Mach-O file that starts with `magic`; `None` for any
/// other file.
fn macho_edges(file: &mut File, magic: [u8; 4]) -> Option<EdgeTables> {
    let big = match magic {
        [0xcf, 0xfa, 0xed, 0xfe] | [0xce, 0xfa, 0xed, 0xfe] => false,
        [0xfe, 0xed, 0xfa, 0xcf] | [0xfe, 0xed, 0xfa, 0xce] => true,
        _ => return None,
    };
    let endian = Endian { big };
    let header = read_at(file, 0, 32)?;
    let wide = matches!(endian.u32(&header, 0)?, 0xfeed_facf | 0xcffa_edfe);
    let commands = endian.u32(&header, 16)? as usize;
    let commands_size = endian.u32(&header, 20)? as usize;
    let start = if wide { 32 } else { 28 };
    let bytes = read_at(file, start, commands_size.min(16 * 1024 * 1024))?;
    let mut edges = EdgeTables::default();
    let mut at = 0usize;
    for _ in 0..commands.min(4096) {
        let command = endian.u32(&bytes, at)?;
        let size = endian.u32(&bytes, at + 4)? as usize;
        if size < 8 {
            return None;
        }
        // LC_SEGMENT_64 (0x19) / LC_SEGMENT (0x1) list their sections.
        let (first, section_size, count_at) = match command {
            0x19 => (72, 80, 64),
            0x1 => (56, 68, 48),
            _ => {
                at += size;
                continue;
            }
        };
        let count = endian.u32(&bytes, at + count_at)? as usize;
        for index in 0..count.min(4096) {
            let section = at + first + index * section_size;
            let name = bytes.get(section..section + 16)?;
            let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(16)];
            // The names of the section and its segment, its address, its size.
            let size = if section_size == 80 {
                endian.u64(&bytes, section + 40)?
            } else {
                u64::from(endian.u32(&bytes, section + 36)?)
            };
            edges.add(name, size);
        }
        at += size;
    }
    Some(edges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn have(program: &str) -> bool {
        which::which(program).is_ok()
    }

    /// Build `source` with `compiler` and `flags` into `dir`, returning the
    /// binary.
    fn build(dir: &Path, compiler: &str, flags: &[&str], source: &str) -> std::path::PathBuf {
        let src = dir.join(format!("{}.c", compiler.replace('/', "_")));
        let out = dir.join(format!("{}.bin", compiler.replace('/', "_")));
        std::fs::write(&src, source).unwrap();
        let status = Command::new(compiler)
            .args(flags)
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success(), "{compiler} {flags:?} failed");
        out
    }

    const TRACE_PC_PROGRAM: &str = "void __sanitizer_cov_trace_pc(void) {}\n\
         int parse_record(int v) { return v > 3 ? v * 2 : v; }\n\
         int main(int argc, char **argv) { (void)argv; return parse_record(argc); }\n";

    const GUARD_PROGRAM: &str = "#include <stdint.h>\n\
         void __sanitizer_cov_trace_pc_guard_init(uint32_t *a, uint32_t *b) { (void)a; (void)b; }\n\
         void __sanitizer_cov_trace_pc_guard(uint32_t *g) { (void)g; }\n\
         void __sanitizer_cov_trace_pc(void) {}\n\
         int parse_record(int v) { return v > 3 ? v * 2 : v; }\n\
         int main(int argc, char **argv) { (void)argv; return parse_record(argc); }\n";

    #[test]
    fn a_gcc_trace_pc_binary_is_told_from_a_clang_guard_binary() {
        let dir = tempfile::tempdir().unwrap();
        if have("gcc") {
            let binary = build(
                dir.path(),
                "gcc",
                &["-O1", "-g", "-fsanitize-coverage=trace-pc"],
                TRACE_PC_PROGRAM,
            );
            assert_eq!(of_binary(&binary), Some(CoverageInstrumentation::TracePc));
        } else {
            eprintln!("skip: gcc unavailable");
        }
        // The MSVC linker merges clang's `.SCOV$GM` guard section into
        // another section, so a guard binary linked on Windows has no section
        // that marks it.
        if cfg!(windows) {
            eprintln!("skip: an MSVC-linked guard binary has no guard section");
        } else if have("clang") {
            let binary = build(
                dir.path(),
                "clang",
                &["-O1", "-fsanitize-coverage=trace-pc-guard"],
                GUARD_PROGRAM,
            );
            assert_eq!(
                of_binary(&binary),
                Some(CoverageInstrumentation::TracePcGuard)
            );
        } else {
            eprintln!("skip: clang unavailable");
        }
    }

    const COUNTER_PROGRAM: &str = "#include <stdint.h>\n\
         void __sanitizer_cov_8bit_counters_init(uint8_t *a, uint8_t *b) { (void)a; (void)b; }\n\
         void __sanitizer_cov_trace_pc_guard_init(uint32_t *a, uint32_t *b) { (void)a; (void)b; }\n\
         void __sanitizer_cov_trace_pc_guard(uint32_t *g) { (void)g; }\n\
         int parse_record(int v) { return v > 3 ? v * 2 : v; }\n\
         int main(int argc, char **argv) { (void)argv; return parse_record(argc); }\n";

    /// A harness whose target counts its own edges is told from one that calls
    /// the driver for each, and either says how many edges it has: both number
    /// the same edges of one program.
    #[test]
    fn an_inline_counter_binary_is_recognised_and_its_edges_are_counted() {
        if cfg!(windows) || !have("clang") {
            eprintln!("skip: needs clang and an ELF or Mach-O binary");
            return;
        }
        let count = |coverage: &str| {
            let dir = tempfile::tempdir().unwrap();
            let binary = build(
                dir.path(),
                "clang",
                &["-O1", &format!("-fsanitize-coverage={coverage}")],
                COUNTER_PROGRAM,
            );
            (of_binary(&binary), edge_count(&binary))
        };
        let (kind, counters) = count("inline-8bit-counters,trace-cmp");
        assert_eq!(kind, Some(CoverageInstrumentation::Inline8BitCounters));
        assert_eq!(kind.unwrap().label(), "sancov-inline-8bit-counters");
        let (kind, guards) = count("trace-pc-guard");
        assert_eq!(kind, Some(CoverageInstrumentation::TracePcGuard));
        assert_eq!(counters, guards);
        assert!(counters >= Some(2), "one for each function: {counters:?}");
        // A project's archive with guards beside a harness with counters.
        let (_, both) = count("trace-pc-guard,inline-8bit-counters");
        assert_eq!(both, counters.map(|edges| edges * 2));
        let (_, none) = count("trace-cmp");
        assert_eq!(none, Some(0));
        let script = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(script.path(), "#!/bin/sh\n").unwrap();
        assert_eq!(edge_count(script.path()), None);
    }

    /// The Mach-O sections are read by their place in the load commands.
    #[test]
    fn a_macho_binary_gives_its_edge_tables() {
        let mut image = Vec::new();
        for word in [0xfeed_facfu32, 0x0100_000c, 0, 2, 1, 72 + 160, 0, 0] {
            image.extend_from_slice(&word.to_le_bytes());
        }
        image.extend_from_slice(&0x19u32.to_le_bytes());
        image.extend_from_slice(&(72u32 + 160).to_le_bytes());
        image.extend_from_slice(&[0u8; 56]);
        image.extend_from_slice(&2u32.to_le_bytes());
        image.extend_from_slice(&[0u8; 4]);
        for (name, size) in [("__sancov_guards", 40u64), ("__sancov_cntrs", 300)] {
            let mut section = [0u8; 80];
            section[..name.len()].copy_from_slice(name.as_bytes());
            section[16..22].copy_from_slice(b"__DATA");
            section[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
            section[40..48].copy_from_slice(&size.to_le_bytes());
            image.extend_from_slice(&section);
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &image).unwrap();
        assert_eq!(edge_count(file.path()), Some(310));
        assert_eq!(
            of_binary(file.path()),
            Some(CoverageInstrumentation::Inline8BitCounters)
        );
    }

    /// A Go harness has a counter for each edge of the packages that were compiled
    /// for a fuzzer. No section counts the blocks of `-cover`, or says that there are
    /// none: the tag that bhf builds with does, on every system.
    #[test]
    fn a_go_binary_built_for_a_fuzzer_is_told_from_any_other() {
        if cfg!(windows) || !have("go") {
            eprintln!("skip: needs go and an ELF or Mach-O binary");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/m\n").unwrap();
        // No comparison, or it would call the fuzzer that is not there.
        std::fs::write(
            dir.path().join("main.go"),
            "package main\n\nimport \"os\"\n\nfunc main() {\n\tif _, set := os.LookupEnv(\"A\"); set {\n\t\tos.Exit(1)\n\t}\n}\n",
        )
        .unwrap();
        let build = |flags: &[&str]| {
            let binary = dir.path().join("main");
            let status = Command::new("go")
                .arg("build")
                .args(flags)
                .args(["-o", "main", "."])
                .current_dir(dir.path())
                .env("GOTOOLCHAIN", "local")
                .env("GOFLAGS", "")
                .status()
                .unwrap();
            assert!(status.success(), "{flags:?}");
            (of_binary(&binary), edge_count(&binary))
        };
        let (kind, edges) = build(&["-gcflags=-d=libfuzzer"]);
        assert_eq!(kind, Some(CoverageInstrumentation::GoCounters));
        assert!((2..100).contains(&edges.unwrap()), "{edges:?}");
        assert_eq!(
            build(&["-cover", "-tags=bhf_blocks"]),
            (Some(CoverageInstrumentation::GoCover), Some(0))
        );
        assert_eq!(build(&[]), (None, Some(0)));

        let counters = "-gcflags=-d=libfuzzer";
        for (tag, flag, kind, counted) in [
            (
                GO_COUNTERS_TAG,
                counters,
                Some(CoverageInstrumentation::GoCounters),
                edges,
            ),
            (
                GO_BLOCKS_TAG,
                "-cover",
                Some(CoverageInstrumentation::GoCover),
                None,
            ),
            ("other", "-trimpath", None, None),
        ] {
            let status = Command::new("go")
                .args(["build", "-o", "main.exe", flag, &format!("-tags={tag}")])
                .arg(".")
                .current_dir(dir.path())
                .env("GOTOOLCHAIN", "local")
                .env("GOFLAGS", "")
                .env("GOOS", "windows")
                .env("CGO_ENABLED", "0")
                .status()
                .unwrap();
            assert!(status.success(), "{tag}");
            let binary = dir.path().join("main.exe");
            assert_eq!(of_binary(&binary), kind, "{tag}");
            // `os` has more branches for one system than for another.
            assert_eq!(edge_count(&binary).is_some(), counted.is_some(), "{tag}");
            assert!(edge_count(&binary).is_none_or(|edges| edges >= 2), "{tag}");
        }
    }

    /// What a finding says of its harness is a value of the published schema.
    #[test]
    fn every_label_is_in_the_schema_of_a_finding() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/bhf.finding.v1.schema.json"))
                .unwrap();
        fn labels(value: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
            match value {
                serde_json::Value::Object(map) => map
                    .get("coverage_instrumentation")
                    .and_then(|field| field.get("enum")?.as_array())
                    .or_else(|| map.values().find_map(labels)),
                serde_json::Value::Array(items) => items.iter().find_map(labels),
                _ => None,
            }
        }
        let known = labels(&schema).expect("the schema lists the labels");
        for kind in [
            CoverageInstrumentation::Inline8BitCounters,
            CoverageInstrumentation::TracePcGuard,
            CoverageInstrumentation::TracePc,
            CoverageInstrumentation::GoCounters,
            CoverageInstrumentation::GoCover,
        ] {
            assert!(known.iter().any(|label| label == kind.label()), "{kind:?}");
        }
    }

    /// Foreign binaries are read too: a 64-bit and a 32-bit cross build.
    #[test]
    fn cross_built_trace_pc_binaries_are_recognised() {
        let dir = tempfile::tempdir().unwrap();
        for compiler in ["aarch64-linux-gnu-gcc", "arm-linux-gnueabihf-gcc"] {
            if !have(compiler) {
                eprintln!("skip: {compiler} unavailable");
                continue;
            }
            let binary = build(
                dir.path(),
                compiler,
                &["-O1", "-g", "-fsanitize-coverage=trace-pc"],
                TRACE_PC_PROGRAM,
            );
            assert_eq!(
                of_binary(&binary),
                Some(CoverageInstrumentation::TracePc),
                "{compiler}"
            );
        }
    }

    #[test]
    fn a_binary_without_coverage_hooks_and_a_script_are_not_identified() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("launcher");
        std::fs::write(&script, "#!/bin/sh\nexec python3 harness.py \"$@\"\n").unwrap();
        assert_eq!(of_binary(&script), None);
        assert_eq!(of_binary(&dir.path().join("missing")), None);
        if have("gcc") {
            let binary = build(
                dir.path(),
                "gcc",
                &["-O1"],
                "int main(void) { return 0; }\n",
            );
            assert_eq!(of_binary(&binary), None);
        }
    }

    /// bhf's driver defines the guard-less hook whatever the build, so a
    /// harness linked with it is labelled `trace-pc` only when its own code
    /// was compiled with that coverage, natively and for another target.
    #[test]
    fn a_driver_linked_harness_is_labelled_by_its_compile_not_the_hook() {
        let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.c");
        std::fs::write(
            &target,
            "#include <stddef.h>\n#include <stdint.h>\n\
             int bhf_run_one(const uint8_t *data, size_t size) {\n\
                 return size > 3 && data[0] == 'A' ? data[1] : 0;\n\
             }\n",
        )
        .unwrap();
        for compiler in ["gcc", "aarch64-linux-gnu-gcc"] {
            if !have(compiler) {
                eprintln!("skip: {compiler} unavailable");
                continue;
            }
            let link = |name: &str, coverage: &[&str]| {
                let object = dir.path().join(format!("{compiler}-{name}-driver.o"));
                let status = Command::new(compiler)
                    .args(["-O1", "-g", "-D_GNU_SOURCE", "-c", "-o"])
                    .arg(&object)
                    .arg(&driver)
                    .status()
                    .unwrap();
                assert!(status.success(), "{compiler}: the driver compiles");
                // MinGW's gcc adds `.exe` to an output named without one.
                let binary = dir
                    .path()
                    .join(format!("{compiler}-{name}{}", std::env::consts::EXE_SUFFIX));
                let status = Command::new(compiler)
                    .args(["-O1", "-g"])
                    .args(coverage)
                    .arg(&target)
                    .arg(&object)
                    .arg("-o")
                    .arg(&binary)
                    .status()
                    .unwrap();
                assert!(
                    status.success(),
                    "{compiler} {coverage:?}: the harness links"
                );
                binary
            };
            let plain = link("plain", &[]);
            assert_eq!(
                of_binary(&plain),
                None,
                "{compiler}: no coverage was compiled in"
            );
            let covered = link("covered", &["-fsanitize-coverage=trace-pc,trace-cmp"]);
            assert_eq!(
                of_binary(&covered),
                Some(CoverageInstrumentation::TracePc),
                "{compiler}"
            );
        }
    }

    #[test]
    fn only_a_recorded_compile_with_trace_pc_counts() {
        let section = |strings: &[&str]| -> Vec<u8> {
            strings
                .iter()
                .flat_map(|s| [s.as_bytes(), b"\0"].concat())
                .collect()
        };
        assert!(records_trace_pc(&section(&[
            "parse.c",
            "GNU C17 13.3.0 -mtune=generic -g -O1 -fsanitize-coverage=trace-pc,trace-cmp -fPIE",
        ])));
        assert!(records_trace_pc(&section(&[
            "GNU C17 12.4.0 -meb -g -fsanitize-coverage=trace-cmp,trace-pc"
        ])));
        // Inline in `.debug_info`, after binary attribute bytes.
        let mut info = vec![0x01, 0x11, 0x25];
        info.extend_from_slice(b"GNU C11 13.3.0 -g -fsanitize-coverage=trace-pc\0\x0c");
        assert!(records_trace_pc(&info));
        for unrelated in [
            // The driver itself, and any other object, compiled without it.
            "GNU C17 13.3.0 -mtune=generic -g -O1",
            // Another coverage kind, or the option's text outside a producer.
            "GNU C17 13.3.0 -g -fsanitize-coverage=trace-cmp",
            "GNU C17 13.3.0 -g -fsanitize-coverage=trace-pc-guard",
            "#define COVERAGE -fsanitize-coverage=trace-pc",
            "GNU C17 13.3.0 -g -Xfsanitize-coverage=trace-pc",
        ] {
            assert!(!records_trace_pc(&section(&[unrelated])), "{unrelated}");
        }
    }

    /// A MinGW PE names its debug sections through the COFF string table; a
    /// `trace-pc` producer there labels it, a `.SCOVP` section is clang's.
    #[test]
    fn a_pe_binary_is_read_through_its_long_section_names() {
        fn pe(section_name: &[u8; 8], strings: &[u8], data: &[u8]) -> Vec<u8> {
            let mut image = vec![0u8; 0x40];
            image[0..2].copy_from_slice(b"MZ");
            image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            let data_at = 0x40 + 24 + 40;
            let symbols_at = data_at + data.len();
            image.extend_from_slice(b"PE\0\0");
            image.extend_from_slice(&0x8664u16.to_le_bytes());
            image.extend_from_slice(&1u16.to_le_bytes());
            image.extend_from_slice(&0u32.to_le_bytes());
            image.extend_from_slice(&(symbols_at as u32).to_le_bytes());
            image.extend_from_slice(&0u32.to_le_bytes());
            image.extend_from_slice(&0u16.to_le_bytes());
            image.extend_from_slice(&0u16.to_le_bytes());
            let mut header = [0u8; 40];
            header[..8].copy_from_slice(section_name);
            header[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
            header[20..24].copy_from_slice(&(data_at as u32).to_le_bytes());
            image.extend_from_slice(&header);
            image.extend_from_slice(data);
            image.extend_from_slice(&((strings.len() + 4) as u32).to_le_bytes());
            image.extend_from_slice(strings);
            image
        }
        let dir = tempfile::tempdir().unwrap();
        let read = |name: &str, image: Vec<u8>| {
            let path = dir.path().join(name);
            std::fs::write(&path, image).unwrap();
            of_binary(&path)
        };
        let producer = b"GNU C17 13.2.0 -g -O1 -fsanitize-coverage=trace-pc,trace-cmp\0";
        assert_eq!(
            read(
                "traced.exe",
                pe(b"/4\0\0\0\0\0\0", b".debug_str\0", producer)
            ),
            Some(CoverageInstrumentation::TracePc)
        );
        assert_eq!(
            read(
                "plain.exe",
                pe(b"/4\0\0\0\0\0\0", b".debug_str\0", b"GNU C17 13.2.0 -g\0")
            ),
            None
        );
        // The producer counts only in a debug section.
        assert_eq!(read("data.exe", pe(b".rdata\0\0", b"", producer)), None);
        assert_eq!(
            read("guard.exe", pe(b".SCOVP$G", b"", b"\0\0\0\0")),
            Some(CoverageInstrumentation::TracePcGuard)
        );
    }
}
