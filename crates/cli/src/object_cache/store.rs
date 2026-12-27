// SPDX-License-Identifier: Apache-2.0

//! The kept objects, each with a record of what it was made from.
//!
//! An object is found by the words of its compile, and it is taken only while
//! the record still holds: every file the compiler read has the content it had,
//! and no header stands where the compiler would have found it first.

use super::command::{split_include_dirs, Unit};
use super::units_dir;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

/// The layout of the records; another one's objects are not found.
const FORMAT: &str = "bhf-object-1";

/// The lock file that says how many bytes the kept objects take. They may take
/// fewer, but never more.
const BYTES: &str = "bytes";

/// The variables that change what a compiler reads or says.
const COMPILER_ENV: &[&str] = &[
    "PATH",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "COMPILER_PATH",
    "GCC_EXEC_PREFIX",
    "CCC_OVERRIDE_OPTIONS",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
];

/// The variables among them that list directories to search for headers.
const INCLUDE_DIR_ENV: &[&str] = &["CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"];

/// What an object was made from.
#[derive(Debug, Serialize, Deserialize)]
struct Record {
    /// The files the compiler read, the source among them, and their digests.
    read: Vec<(String, String)>,
    /// The headers they ask for with `__has_include`.
    asked: Vec<String>,
    /// Digest of the places, among all that were searched, where a header of
    /// one of these names stands.
    found: String,
    /// What the compiler said.
    said: String,
    object: String,
}

/// Where the object of a unit is looked for.
pub(super) struct Keys {
    /// An object made from files that every harness directory sees alike.
    anywhere: String,
    /// An object made from a file of the directory the command runs in.
    here: String,
    /// The directories searched for headers.
    dirs: Vec<PathBuf>,
    /// The forced headers of the harness directory that count by what they say.
    forced: Vec<PathBuf>,
    relative_source: bool,
}

pub(super) struct Store {
    dir: PathBuf,
    max_bytes: u64,
    cwd: PathBuf,
    /// Digest of the compiler and the environment it reads.
    compiler: String,
    environment_dirs: Vec<PathBuf>,
    digests: RefCell<HashMap<PathBuf, Option<String>>>,
    listings: RefCell<HashMap<PathBuf, Rc<HashSet<OsString>>>>,
}

/// A lock file, held until it is dropped.
pub(super) struct Lock(fs::File);

impl Store {
    /// The objects in `dir`, which may take `max_bytes`, for a `compiler` run
    /// in `cwd`.
    pub(super) fn open(
        dir: &Path,
        max_bytes: u64,
        compiler: &Path,
        cwd: &Path,
    ) -> io::Result<Self> {
        fs::create_dir_all(units_dir(dir))?;
        fs::create_dir_all(dir.join("locks"))?;
        let program = fs::canonicalize(compiler)?;
        let metadata = fs::metadata(&program)?;
        let mut digest = Sha256::new();
        field(&mut digest, FORMAT);
        field(&mut digest, compiler.as_os_str());
        field(&mut digest, program.as_os_str());
        for number in [
            metadata.size() as i64,
            metadata.mtime(),
            metadata.mtime_nsec(),
        ] {
            field(&mut digest, number.to_string());
        }
        for name in COMPILER_ENV {
            field(&mut digest, name);
            field(&mut digest, std::env::var_os(name).unwrap_or_default());
        }
        let environment_dirs = INCLUDE_DIR_ENV
            .iter()
            .filter_map(std::env::var_os)
            .flat_map(|dirs| std::env::split_paths(&dirs).collect::<Vec<_>>())
            .collect();
        Ok(Self {
            dir: dir.to_path_buf(),
            max_bytes,
            cwd: cwd.to_path_buf(),
            compiler: hex(digest),
            environment_dirs,
            digests: RefCell::default(),
            listings: RefCell::default(),
        })
    }

    /// The keys of `unit` compiled with `flags`.
    ///
    /// A directory to search under the current one is written without it, so
    /// that the harness directories of a sweep, which each search their own,
    /// find each other's objects. So is a header that is forced into the source,
    /// with what it says, if it only defines macros. Every other word is taken as
    /// it stands.
    pub(super) fn keys(&self, flags: &[String], unit: &Unit) -> Keys {
        let (dirs, rest) = split_include_dirs(flags);
        // A coverage mapping names the files that define the macros of a source.
        let mapped = rest.contains(&"-fcoverage-mapping");
        let mut digest = Sha256::new();
        field(&mut digest, &self.compiler);
        let mut forced = Vec::new();
        let mut words = rest.iter().copied();
        while let Some(word) = words.next() {
            field(&mut digest, word);
            if word != "-include" {
                continue;
            }
            let header = words.next().unwrap_or_default();
            let path = self.cwd.join(header);
            let own = path.strip_prefix(&self.cwd).ok().zip(fs::read(&path).ok());
            match own.filter(|(_, text)| !mapped && only_directives(text)) {
                Some((below, text)) => {
                    field(&mut digest, below.as_os_str());
                    field(&mut digest, OsStr::from_bytes(&text));
                    forced.push(path);
                }
                None => field(&mut digest, header),
            }
        }
        for (option, dir) in &dirs {
            field(&mut digest, option);
            match Path::new(dir).strip_prefix(&self.cwd) {
                Ok(below) => {
                    field(&mut digest, ".");
                    field(&mut digest, below.as_os_str());
                }
                Err(_) => field(&mut digest, dir),
            }
        }
        field(&mut digest, unit.language.as_deref().unwrap_or("-"));
        field(&mut digest, &unit.source);
        let anywhere = hex(digest);

        let mut digest = Sha256::new();
        field(&mut digest, &anywhere);
        field(&mut digest, self.cwd.as_os_str());
        let searched = dirs.iter().map(|(_, dir)| Path::new(dir));
        let mut keys = Keys {
            here: hex(digest),
            anywhere,
            dirs: vec![self.cwd.clone()],
            forced,
            relative_source: Path::new(&unit.source).is_relative(),
        };
        keys.dirs.extend(searched.map(|dir| self.cwd.join(dir)));
        keys.dirs
            .extend(self.environment_dirs.iter().map(|dir| self.cwd.join(dir)));
        keys
    }

    /// Put the kept object of `keys` at `object`, and return what the compiler
    /// said when it made it. `None` when none was made from what is there now.
    pub(super) fn take(&self, keys: &Keys, object: &Path) -> Option<String> {
        [&keys.here, &keys.anywhere]
            .into_iter()
            .find_map(|key| self.take_unit(keys, key, object))
    }

    fn take_unit(&self, keys: &Keys, key: &str, object: &Path) -> Option<String> {
        let path = self.record_path(key);
        let record: Record = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
        let unchanged = record
            .read
            .iter()
            .all(|(file, digest)| self.digest(file).as_deref() == Some(digest));
        if !unchanged || self.found(keys, &record.read, &record.asked) != record.found {
            return None;
        }
        // The object may be replaced or removed at any time, a link to it not.
        link_or_copy(&self.object_path(key), object).ok()?;
        if digest_of(object).as_deref() != Some(&record.object) {
            let _ = fs::remove_file(object);
            return None;
        }
        if let Ok(file) = fs::File::open(&path) {
            let _ = file.set_modified(SystemTime::now());
        }
        Some(record.said)
    }

    /// Wait until no other build compiles the unit of `keys`, or another one
    /// whose key begins alike.
    pub(super) fn lock(&self, keys: &Keys) -> io::Result<Lock> {
        let key = if keys.relative_source {
            &keys.here
        } else {
            &keys.anywhere
        };
        self.lock_file(&key[..2])
    }

    fn lock_file(&self, name: &str) -> io::Result<Lock> {
        let file = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("locks").join(name))?;
        loop {
            // SAFETY: the descriptor is open for as long as `file` lives.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(Lock(file));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    /// Note the names in the directories a compile is about to search, so that
    /// a header put there while it runs does not count as seen by it.
    pub(super) fn before_compile(&self, keys: &Keys) {
        for dir in &keys.dirs {
            self.names_in(dir);
        }
    }

    /// Keep `object`, which the compiler made from the files of `depfile`
    /// (`-MD`) after `started`. Nothing is kept when the object may depend on
    /// anything the record cannot hold.
    pub(super) fn keep(
        &self,
        keys: &Keys,
        object: &Path,
        depfile: &Path,
        said: &[u8],
        started: SystemTime,
    ) -> io::Result<()> {
        let Some(files) = files_read(&fs::read_to_string(depfile)?) else {
            return Ok(());
        };
        let mut read = Vec::new();
        let mut asked = BTreeSet::new();
        // What the compiler said is said again wherever the object is taken.
        let mut bound = memmem::find(said, self.cwd.as_os_str().as_bytes()).is_some();
        for mut file in files {
            let path = self.cwd.join(&file);
            let text = fs::read(&path)?;
            if changed_since(&path, started)? || !note_requests(&text, &mut asked) {
                return Ok(());
            }
            let digest = hex(Sha256::new_with_prefix(&text));
            if let Ok(below) = path.strip_prefix(&self.cwd) {
                match below.to_str() {
                    // Every harness directory that finds the object has it.
                    Some(below) if keys.forced.contains(&path) => file = below.to_owned(),
                    _ => bound = true,
                }
            }
            self.digests.borrow_mut().insert(path, Some(digest.clone()));
            read.push((file, digest));
        }
        let key = if bound { &keys.here } else { &keys.anywhere };
        let asked: Vec<String> = asked.into_iter().collect();
        let record = Record {
            found: self.found(keys, &read, &asked),
            read,
            asked,
            said: String::from_utf8_lossy(said).into_owned(),
            object: digest_of(object).ok_or(io::ErrorKind::NotFound)?,
        };
        let staged = object.with_extension("kept");
        let staged_record = object.with_extension("json");
        link_or_copy(object, &staged)?;
        fs::write(&staged_record, serde_json::to_vec(&record)?)?;
        let bytes = bytes_of(&fs::metadata(&staged)?) + bytes_of(&fs::metadata(&staged_record)?);
        if let Some(_room) = self.make_room(bytes)? {
            fs::rename(&staged, self.object_path(key))?;
            fs::rename(&staged_record, self.record_path(key))?;
        }
        Ok(())
    }

    /// Count `bytes` more for the kept objects. The ones used longest ago go
    /// first if they would take too many with them. No other build adds an
    /// object until the lock is dropped. `None` when `bytes` alone are too many.
    fn make_room(&self, bytes: u64) -> io::Result<Option<Lock>> {
        let Some(room) = self.max_bytes.checked_sub(bytes) else {
            return Ok(None);
        };
        let lock = self.lock_file(BYTES)?;
        let mut file = &lock.0;
        let mut count = String::new();
        file.read_to_string(&mut count)?;
        // Nothing was counted yet, or a run was cut off before it wrote here.
        let mut taken = count.parse().unwrap_or(u64::MAX);
        if taken > room {
            taken = trim(&self.dir, room)?;
        }
        file.rewind()?;
        file.set_len(0)?;
        write!(file, "{}", taken + bytes)?;
        Ok(Some(lock))
    }

    fn record_path(&self, key: &str) -> PathBuf {
        units_dir(&self.dir).join(format!("{key}.json"))
    }

    fn object_path(&self, key: &str) -> PathBuf {
        units_dir(&self.dir).join(format!("{key}.o"))
    }

    fn digest(&self, file: &str) -> Option<String> {
        let path = self.cwd.join(file);
        if let Some(digest) = self.digests.borrow().get(&path) {
            return digest.clone();
        }
        let digest = digest_of(&path);
        self.digests.borrow_mut().insert(path, digest.clone());
        digest
    }

    fn names_in(&self, dir: &Path) -> Rc<HashSet<OsString>> {
        if let Some(names) = self.listings.borrow().get(dir) {
            return Rc::clone(names);
        }
        let names: Rc<HashSet<OsString>> = Rc::new(
            fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|entry| entry.file_name()).collect())
                .unwrap_or_default(),
        );
        self.listings
            .borrow_mut()
            .insert(dir.to_path_buf(), Rc::clone(&names));
        names
    }

    /// Digest of the places where a header of a name in `read` or `asked`
    /// stands, among the directories of `keys` and those of the files read.
    ///
    /// The name a file was included by is some end of its path, and which one
    /// is not known, so each of them counts.
    fn found(&self, keys: &Keys, read: &[(String, String)], asked: &[String]) -> String {
        let mut names: BTreeMap<&OsStr, BTreeSet<PathBuf>> = BTreeMap::new();
        let files = read.iter().map(|(file, _)| file).chain(asked);
        for file in files {
            let parts: Vec<&OsStr> = Path::new(file)
                .components()
                .filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir))
                .map(Component::as_os_str)
                .collect();
            for start in 0..parts.len() {
                names
                    .entry(parts[start])
                    .or_default()
                    .insert(parts[start..].iter().collect());
            }
        }
        let parents: BTreeSet<PathBuf> = read
            .iter()
            .filter_map(|(file, _)| Some(self.cwd.join(file).parent()?.to_path_buf()))
            .collect();
        let mut digest = Sha256::new();
        for (index, dir) in keys.dirs.iter().chain(&parents).enumerate() {
            let present = self.names_in(dir);
            for (first, names) in &names {
                if !present.contains(*first) && *first != ".." {
                    continue;
                }
                for name in names {
                    if name.as_os_str() == *first || dir.join(name).exists() {
                        field(&mut digest, index.to_string());
                        field(&mut digest, name.as_os_str());
                    }
                }
            }
        }
        hex(digest)
    }
}

/// Remove the units used longest ago when all of them take more than `limit`
/// bytes, until they take three quarters of it. Returns what they take then.
fn trim(dir: &Path, limit: u64) -> io::Result<u64> {
    let mut units: HashMap<OsString, (SystemTime, u64)> = HashMap::new();
    for entry in fs::read_dir(units_dir(dir))?.flatten() {
        let (path, Ok(metadata)) = (entry.path(), entry.metadata()) else {
            continue;
        };
        let unit = units
            .entry(path.file_stem().unwrap_or_default().to_owned())
            .or_insert((SystemTime::UNIX_EPOCH, 0));
        unit.0 = unit.0.max(metadata.modified()?);
        unit.1 += bytes_of(&metadata);
    }
    let mut bytes: u64 = units.values().map(|(_, bytes)| bytes).sum();
    if bytes <= limit {
        return Ok(bytes);
    }
    let mut oldest_first: Vec<_> = units.into_iter().collect();
    oldest_first.sort_by_key(|(_, (used, _))| *used);
    for (unit, (_, size)) in oldest_first {
        if bytes <= limit / 4 * 3 {
            break;
        }
        let path = units_dir(dir).join(unit);
        let _ = fs::remove_file(path.with_extension("json"));
        let _ = fs::remove_file(path.with_extension("o"));
        bytes = bytes.saturating_sub(size);
    }
    Ok(bytes)
}

/// What a file takes on the disk. A file system can count the blocks of a new
/// file only when it writes them.
fn bytes_of(metadata: &fs::Metadata) -> u64 {
    metadata.len().max(metadata.blocks() * 512)
}

/// Add a word to a digest, so that no two lists of words read alike.
fn field(digest: &mut Sha256, word: impl AsRef<OsStr>) {
    let word = word.as_ref().as_bytes();
    digest.update((word.len() as u64).to_le_bytes());
    digest.update(word);
}

fn hex(digest: Sha256) -> String {
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn digest_of(path: &Path) -> Option<String> {
    Some(hex(Sha256::new_with_prefix(fs::read(path).ok()?)))
}

/// Never writes over `to`, which may be another link to a kept object.
fn link_or_copy(from: &Path, to: &Path) -> io::Result<()> {
    let _ = fs::remove_file(to);
    match fs::hard_link(from, to) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => fs::copy(from, to).map(|_| ()),
        linked => linked,
    }
}

/// Whether the file was written, or put there, at or after `time`.
fn changed_since(path: &Path, time: SystemTime) -> io::Result<bool> {
    let metadata = fs::metadata(path)?;
    let moved = SystemTime::UNIX_EPOCH
        + std::time::Duration::new(
            metadata.ctime().try_into().unwrap_or(0),
            metadata.ctime_nsec().try_into().unwrap_or(0),
        );
    Ok(metadata.modified()? >= time || moved >= time)
}

/// The files a `-MD` list of one target names.
fn files_read(list: &str) -> Option<Vec<String>> {
    let (_, files) = list.split_once(": ")?;
    let mut names = Vec::new();
    let mut name = String::new();
    let mut chars = files.chars().peekable();
    while let Some(char) = chars.next() {
        match (char, chars.peek()) {
            ('\\', Some('\n')) => {
                chars.next();
                names.push(std::mem::take(&mut name));
            }
            ('\\', Some(&escaped @ (' ' | '#' | '\\'))) => {
                chars.next();
                name.push(escaped);
            }
            ('$', Some('$')) => {
                chars.next();
                name.push('$');
            }
            (' ' | '\n', _) => names.push(std::mem::take(&mut name)),
            _ => name.push(char),
        }
    }
    names.push(name);
    names.retain(|name| !name.is_empty());
    (!names.is_empty()).then_some(names)
}

/// Whether `text` holds nothing but preprocessor directives and comments. No
/// object shows where such a header is: what a macro stands for counts as
/// written where the macro is used.
fn only_directives(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    let (mut in_comment, mut in_directive) = (false, false);
    text.split(['\n', '\r']).all(|line| {
        let mut rest = line.trim();
        while in_comment || rest.starts_with("/*") {
            let opened = if in_comment { 0 } else { 2 };
            let Some((_, after)) = rest[opened..].split_once("*/") else {
                in_comment = true;
                return true;
            };
            in_comment = false;
            rest = after.trim_start();
        }
        let known = in_directive
            || rest.is_empty()
            || rest.starts_with('#')
            || (rest.starts_with("//") && !rest.ends_with('\\'));
        in_directive = rest.ends_with('\\');
        // A comment that goes on in the next line is not followed from here.
        known && rest.rfind("/*") <= rest.rfind("*/")
    })
}

/// Add the headers `text` asks for with `__has_include` to `asked`. False when
/// an object made from it depends on more than the files the compiler lists:
/// the time of the compile, a file the assembler reads, or whether there is one
/// to embed.
fn note_requests(text: &[u8], asked: &mut BTreeSet<String>) -> bool {
    const READS_MORE: &[&str] = &[
        "__DATE__",
        "__TIME__",
        "__TIMESTAMP__",
        ".incbin",
        "__has_embed",
    ];
    let reads_more = READS_MORE
        .iter()
        .any(|word| memmem::find(text, word.as_bytes()).is_some());
    if reads_more {
        return false;
    }
    const REQUEST: &[u8] = b"__has_include";
    memmem::find_iter(text, REQUEST).all(|at| {
        let after = &text[at + REQUEST.len()..];
        let after = after
            .strip_prefix(b"_next")
            .unwrap_or(after)
            .trim_ascii_start();
        let Some(argument) = after.strip_prefix(b"(") else {
            return true;
        };
        let argument = argument.trim_ascii_start();
        let end = match argument.first() {
            Some(b'<') => b'>',
            Some(b'"') => b'"',
            // The macro's own definition for a compiler without it.
            _ => return text[..at].trim_ascii_end().ends_with(b"define"),
        };
        match memchr::memchr(end, &argument[1..]) {
            Some(length) => {
                asked.insert(String::from_utf8_lossy(&argument[1..=length]).into_owned());
                true
            }
            None => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_files_read_is_split_as_make_would() {
        let list = "unit: main.c /p/with\\ space/a.c \\\n  /usr/include/stdio.h \\\n  ./x$$y.h /p/a\\#b.h\n";
        assert_eq!(
            files_read(list).unwrap(),
            [
                "main.c",
                "/p/with space/a.c",
                "/usr/include/stdio.h",
                "./x$y.h",
                "/p/a#b.h"
            ]
        );
        assert_eq!(files_read("unit:\n"), None);
    }

    #[test]
    fn text_that_says_more_than_its_headers_is_noticed() {
        let mut asked = BTreeSet::new();
        let mut plain = |text: &str| note_requests(text.as_bytes(), &mut asked);
        assert!(plain("int main(void) { return 0; }"));
        assert!(plain(
            "#ifdef __has_include\n#if __has_include (<sys/random.h>) || __has_include_next(\"a/b.h\")"
        ));
        assert!(plain("# define __has_include(x) 0\n"));
        assert!(!plain("const char *built = __DATE__;"));
        assert!(!plain("puts(__TIME__);"));
        assert!(!plain("__TIMESTAMP__"));
        assert!(!plain("__asm__(\".incbin \\\"blob.bin\\\"\");"));
        assert!(!plain("#if __has_include(CONFIG_HEADER)\n"));
        assert!(!plain("#if __has_embed(\"blob.bin\") == 1\n"));
        assert_eq!(
            asked.into_iter().collect::<Vec<_>>(),
            ["a/b.h", "sys/random.h"]
        );
    }

    #[test]
    fn a_header_of_macros_is_told_from_one_that_declares() {
        for text in [
            "",
            "#define LIMIT 64\n\n  # undef X\n",
            "/* bhf: macros\n * int a; */ #define A 1\n// int b;\n#include <stdio.h>\n",
            "#define SUM(a, b) \\\n    ((a) + \\\n     (b)) /* both */\n#pragma once\n",
        ] {
            assert!(only_directives(text.as_bytes()), "{text}");
        }
        for text in [
            "int a;\n",
            "#define A 1\nextern int a;\n",
            "#define A 1\rextern int a;\r",
            "/* one */ int a;\n",
            "/*/\n#define A */ int a;\n",
            "#define A \\\n  1\nint a;\n",
            "#define A 1 /* goes\n on */ int a;\n",
            "// goes on \\\n#define A 1\n",
        ] {
            assert!(!only_directives(text.as_bytes()), "{text}");
        }
    }

    /// Whatever their keys are, and whichever build adds one: the kept objects
    /// never take more than they may, and the one added last is among them.
    #[test]
    fn the_kept_objects_stay_within_their_limit() {
        const LIMIT: u64 = 300 * 1024;
        let work = tempfile::tempdir().unwrap();
        let (cache, object) = (work.path().join("cache"), work.path().join("part.o"));
        let depfile = work.path().join("part.d");
        fs::write(work.path().join("part.c"), "").unwrap();
        fs::write(&depfile, "unit: part.c\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let keep = |define: String, bytes: usize| {
            let compiler = std::env::current_exe().unwrap();
            let store = Store::open(&cache, LIMIT, &compiler, work.path()).unwrap();
            let unit = Unit {
                language: None,
                source: "part.c".to_owned(),
            };
            let keys = store.keys(&[define], &unit);
            let _ = fs::remove_file(&object);
            fs::write(&object, vec![1_u8; bytes]).unwrap();
            store
                .keep(&keys, &object, &depfile, b"", SystemTime::now())
                .unwrap();
            store.take(&keys, &work.path().join("taken.o")).is_some()
        };
        let taken = || -> u64 {
            fs::read_dir(cache.join("units"))
                .unwrap()
                .map(|entry| entry.unwrap().metadata().unwrap().blocks() * 512)
                .sum()
        };
        for number in 0..40 {
            assert!(keep(format!("-DNUMBER={number}"), 40 * 1024), "{number}");
            assert!(taken() <= LIMIT, "{} bytes after {number}", taken());
        }
        assert!(taken() > LIMIT / 2, "{} bytes", taken());
        // A run that was cut off can leave the count of the bytes unwritten.
        fs::write(cache.join("locks/bytes"), "").unwrap();
        assert!(keep("-DCUT_OFF".to_owned(), 40 * 1024));
        assert!(taken() <= LIMIT, "{} bytes", taken());
        let before = taken();
        assert!(!keep("-DTOO_LARGE".to_owned(), 400 * 1024));
        assert_eq!(taken(), before);
    }

    #[test]
    fn the_units_used_longest_ago_give_way() {
        let dir = tempfile::tempdir().unwrap();
        let units = dir.path().join("units");
        fs::create_dir(&units).unwrap();
        for (age, unit) in [(1, "new"), (3, "old"), (2, "middle")] {
            for extension in ["o", "json"] {
                let path = units.join(unit).with_extension(extension);
                fs::write(&path, vec![1_u8; 40 * 1024]).unwrap();
                let used = SystemTime::now() - std::time::Duration::from_secs(age * 60);
                fs::File::open(&path).unwrap().set_modified(used).unwrap();
            }
        }
        let left = || {
            let mut left: Vec<_> = fs::read_dir(&units)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            left.sort();
            left
        };
        assert_eq!(trim(dir.path(), 240 * 1024).unwrap(), 240 * 1024);
        assert_eq!(left().len(), 6);
        assert_eq!(trim(dir.path(), 200 * 1024).unwrap(), 80 * 1024);
        assert_eq!(left(), ["new.json", "new.o"]);
    }
}
