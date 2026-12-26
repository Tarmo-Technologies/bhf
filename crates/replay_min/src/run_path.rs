// SPDX-License-Identifier: Apache-2.0

//! Where a program says that its libraries are: the run path that it was linked
//! with (`-Wl,-rpath`), and the ones it names with a directory.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// The directories that hold a library `binary` needs, by what it says itself;
/// none when it is no ELF file, or a static one. A directory without one stays
/// out: a sandbox shows the program these directories, and the scanned tree may
/// have chosen the options that `binary` was linked with.
pub(crate) fn library_dirs(binary: &Path) -> Vec<PathBuf> {
    let Some(names) = Names::of(binary) else {
        return Vec::new();
    };
    let origin = binary.parent().unwrap_or(Path::new("")).to_string_lossy();
    let expanded = |dir: &str| {
        let dir = dir.replace("${ORIGIN}", &origin);
        PathBuf::from(dir.replace("$ORIGIN", &origin))
    };
    let (named, looked_for): (Vec<&String>, Vec<&String>) =
        names.needed.iter().partition(|name| name.contains('/'));
    let run_path = names.run_path.iter().flat_map(|path| path.split(':'));
    let mut dirs: Vec<PathBuf> = run_path
        .map(expanded)
        .filter(|dir| looked_for.iter().any(|name| dir.join(name).is_file()))
        .collect();
    let named = named.into_iter().map(|name| expanded(name));
    dirs.extend(named.filter_map(|file| Some(file.parent()?.to_path_buf())));
    dirs.retain(|dir| dir.is_absolute());
    dirs
}

/// What the dynamic section of an ELF file names.
struct Names {
    needed: Vec<String>,
    run_path: Vec<String>,
}

/// A part of the file that the program finds at an address.
struct Segment {
    kind: u64,
    offset: u64,
    address: u64,
    size: u64,
}

/// The kinds of segments and the tags of the dynamic section, as elf(5) has them.
const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;

/// The most that is read of the file at once: the file is not to be trusted.
const MOST_READ: u64 = 16 * 1024 * 1024;

impl Names {
    fn of(binary: &Path) -> Option<Self> {
        let mut file = File::open(binary).ok()?;
        let header = read_at(&mut file, 0, 64)?;
        if !header.starts_with(b"\x7fELF") {
            return None;
        }
        // A 64-bit file has 8 bytes for an address, and a 32-bit one 4.
        let word = if header[4] == 2 { 8 } else { 4 };
        let number = |bytes: &[u8], at: usize, len: usize| -> Option<u64> {
            let bytes = bytes.get(at..at + len)?.iter();
            let push = |value: u64, byte: &u8| (value << 8) | u64::from(*byte);
            Some(match header[5] {
                2 => bytes.fold(0, push),
                _ => bytes.rev().fold(0, push),
            })
        };
        let (table, entry_size, entries) = match word {
            8 => (0x20, 0x36, 0x38),
            _ => (0x1c, 0x2a, 0x2c),
        };
        let table = number(&header, table, word)?;
        let entry_size = number(&header, entry_size, 2)?;
        let entries = number(&header, entries, 2)?;
        let table = read_at(&mut file, table, entry_size * entries)?;
        let segment = |entry: &[u8]| -> Option<Segment> {
            let (offset, address, size) = match word {
                8 => (8, 16, 32),
                _ => (4, 8, 16),
            };
            Some(Segment {
                kind: number(entry, 0, 4)?,
                offset: number(entry, offset, word)?,
                address: number(entry, address, word)?,
                size: number(entry, size, word)?,
            })
        };
        let segments: Vec<Segment> = table
            .chunks(usize::try_from(entry_size).ok()?.max(1))
            .filter_map(segment)
            .collect();
        let dynamic = segments.iter().find(|segment| segment.kind == PT_DYNAMIC)?;
        let dynamic = read_at(&mut file, dynamic.offset, dynamic.size)?;
        let tags: Vec<(u64, u64)> = dynamic
            .chunks(2 * word)
            .filter_map(|entry| Some((number(entry, 0, word)?, number(entry, word, word)?)))
            .collect();
        let value_of = |wanted: u64| tags.iter().find(|(tag, _)| *tag == wanted);
        let (_, address) = *value_of(DT_STRTAB)?;
        let (_, size) = *value_of(DT_STRSZ)?;
        let loaded = segments.iter().find(|segment| {
            segment.kind == PT_LOAD
                && (segment.address..segment.address.saturating_add(segment.size))
                    .contains(&address)
        })?;
        let texts = loaded.offset.checked_add(address - loaded.address)?;
        let texts = read_at(&mut file, texts, size)?;
        let text = |at: u64| -> Option<String> {
            let text = texts.get(usize::try_from(at).ok()?..)?;
            let end = text.iter().position(|byte| *byte == 0)?;
            Some(String::from_utf8_lossy(&text[..end]).into_owned())
        };
        let all = |wanted: &[u64]| -> Vec<String> {
            let values = tags.iter().filter(|(tag, _)| wanted.contains(tag));
            values.filter_map(|(_, value)| text(*value)).collect()
        };
        Some(Self {
            needed: all(&[DT_NEEDED]),
            run_path: all(&[DT_RPATH, DT_RUNPATH]),
        })
    }
}

/// `length` bytes of `file` from `offset` on.
fn read_at(file: &mut File, offset: u64, length: u64) -> Option<Vec<u8>> {
    let length = usize::try_from(Some(length).filter(|length| *length <= MOST_READ)?).ok()?;
    let mut bytes = vec![0; length];
    file.seek(SeekFrom::Start(offset)).ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    /// The directories of the libraries that a program needs are found, and no
    /// other one that its run path has.
    #[test]
    fn a_program_says_where_its_libraries_are() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        for dir in ["lib", "beside", "empty"] {
            fs::create_dir(at(dir)).unwrap();
        }
        fs::write(at("one.c"), "int one(void) { return 0; }\n").unwrap();
        fs::write(at("two.c"), "int two(void) { return 0; }\n").unwrap();
        fs::write(
            at("main.c"),
            "int one(void);\nint two(void);\nint main(void) { return one() + two(); }\n",
        )
        .unwrap();
        let run_path = format!("-Wl,-rpath,{}:$ORIGIN/lib", at("empty").display());
        let cc = |args: &[&str]| {
            let status = Command::new("cc")
                .current_dir(root.path())
                .args(args)
                .status();
            status.is_ok_and(|status| status.success())
        };
        let (two, two_path) = ("beside/libtwo.so", at("beside/libtwo.so"));
        // Without a name of its own, a library is needed by the path it is given by.
        let built = cc(&["-shared", "-fPIC", "one.c", "-o", "lib/libone.so"])
            && cc(&["-shared", "-fPIC", "two.c", "-o", two])
            && cc(&[
                "main.c",
                "-o",
                "main",
                "-Llib",
                "-lone",
                two_path.to_str().unwrap(),
                &run_path,
            ]);
        if !built {
            eprintln!("skipping: no C compiler");
            return;
        }
        assert_eq!(
            library_dirs(&at("main")),
            [at("lib"), at("beside")],
            "{run_path}"
        );
        fs::write(at("script"), "#!/bin/sh\n").unwrap();
        for other in ["script", "missing", "main.c"] {
            assert_eq!(library_dirs(&at(other)), Vec::<PathBuf>::new());
        }
    }

    /// A file that is cut off, or says more than it holds, names nothing.
    #[test]
    fn a_broken_file_is_no_program() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("broken");
        let whole = fs::read(std::env::current_exe().unwrap()).unwrap();
        for length in [3, 5, 63, 64, 200, 1000] {
            fs::write(&file, &whole[..length]).unwrap();
            assert_eq!(library_dirs(&file), Vec::<PathBuf>::new(), "{length}");
        }
        // Every address and size in the header.
        let mut wrong = whole[..whole.len().min(1 << 20)].to_vec();
        wrong[0x18..0x40].fill(0xff);
        fs::write(&file, &wrong).unwrap();
        assert_eq!(library_dirs(&file), Vec::<PathBuf>::new());
    }
}
