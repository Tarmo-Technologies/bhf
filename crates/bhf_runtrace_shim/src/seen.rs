// SPDX-License-Identifier: Apache-2.0

//! What the runtrace log holds already, once it no longer takes every event.
//!
//! The table is shared by every process that writes the log: one harness after
//! another when the target crashes, the children a server forks, the fresh
//! processes bhf starts beside a persistent one. It is the file
//! `<log>.seen`, made when a process first needs it, so a run whose log stays
//! small has none. Where the file cannot be made the table is a mapping the
//! process shares with the children it forks.

use std::ffi::CString;
use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::event_key::{EventKey, Taint};

/// How many subjects of one class the log takes. A target that opens another
/// file for every input makes a new subject with each. With its head a class
/// fills 256 bytes.
const SUBJECTS_PER_CLASS: usize = 62;

/// More than the hooks can tell apart: a target has some dozens.
const CLASSES: usize = 1 << 10;
/// How far from its place a class may be.
const PROBES: usize = 32;
/// The low bits of a class's head count its subjects; the rest is its hash.
const COUNT_MASK: u64 = 0xffff;

/// All zeros when new, as a fresh mapping is.
#[repr(C)]
pub struct Seen {
    executions: AtomicU64,
    /// How far the log was read for the events in it, and their bytes.
    read_to: AtomicU64,
    events: AtomicU64,
    classes: [Class; CLASSES],
    /// Of what the log has a tainted event and no untainted one yet: bhf takes
    /// these for controlled by the input.
    tainted: Subjects<{ 1 << 10 }>,
    /// What the target used untainted: the last quarter of a million.
    untainted: Subjects<{ 1 << 14 }>,
}

/// The events that are alike to bhf's oracles, each with room of its own for
/// the subjects the log has.
#[repr(C, align(64))]
struct Class {
    head: AtomicU64,
    subjects: [AtomicU32; SUBJECTS_PER_CLASS],
}

/// Subjects by a part of their hash, in sets of fifteen, each one cache line. A
/// new one takes the place of the one that is longest in its set, so what the
/// target uses again and again is never missing for long. One that is not
/// there is taken for one that is once in a hundred million times.
struct Subjects<const SETS: usize>([Set; SETS]);

#[repr(C, align(64))]
struct Set {
    entered: AtomicU32,
    marks: [AtomicU32; 15],
}

impl Seen {
    /// Count an execution, over all processes; the ones before it.
    pub fn next_execution(&self) -> u64 {
        self.executions.fetch_add(1, Ordering::Relaxed)
    }

    /// The bytes of events in the log. `read` goes on from the offset it is
    /// given, and returns the one it got to and the bytes of events between;
    /// `None` when it cannot. Of several processes that read the same part
    /// one counts it.
    pub fn count_events(&self, read: impl FnOnce(u64) -> Option<(u64, u64)>) -> Option<u64> {
        let from = self.read_to.load(Ordering::Acquire);
        let (to, found) = read(from)?;
        let counted = self
            .read_to
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire);
        Some(match counted {
            Ok(_) => self.events.fetch_add(found, Ordering::AcqRel) + found,
            Err(_) => self.events.load(Ordering::Acquire),
        })
    }

    /// Whether the log has nothing like this event yet and should get it. It
    /// counts as logged from then on.
    pub fn is_new(&self, key: &EventKey) -> bool {
        // Of a class there is no room for the log may have nothing.
        let new = self
            .class(key.class())
            .is_none_or(|class| class.enter(key.subject()));
        match key.taint {
            Taint::Tainted if new => {
                self.tainted.enter(key.use_of_subject());
                true
            }
            // Until bhf reads this it holds the subject for controlled.
            Taint::FirstUntainted => self.tainted.take(key.use_of_subject()) || new,
            _ => new,
        }
    }

    /// The class of this `hash`, added if need be; `None` where there is no
    /// room for it.
    fn class(&self, hash: u64) -> Option<&Class> {
        // Never the head of an empty place.
        let head = (hash & !COUNT_MASK) | (COUNT_MASK + 1);
        let place = |step| &self.classes[(hash as usize).wrapping_add(step) % CLASSES];
        (0..PROBES).map(place).find(|class| {
            let mut held = class.head.load(Ordering::Relaxed);
            if held == 0 {
                let empty = &class.head;
                let added = empty.compare_exchange(0, head, Ordering::Relaxed, Ordering::Relaxed);
                held = added.map_or_else(|other| other, |_| head);
            }
            held & !COUNT_MASK == head
        })
    }

    pub fn was_untainted(&self, subject: u64) -> bool {
        self.untainted.holds(subject)
    }

    /// Remember that the target used `subject` untainted; whether that is news.
    pub fn note_untainted(&self, subject: u64) -> bool {
        let news = !self.untainted.holds(subject);
        if news {
            self.untainted.enter(subject);
        }
        news
    }

    #[cfg(test)]
    pub fn boxed() -> Box<Self> {
        // SAFETY: atomics of zero are what a new table holds, and the layout
        // is that of the type the box frees.
        unsafe {
            let layout = std::alloc::Layout::new::<Self>();
            Box::from_raw(std::alloc::alloc_zeroed(layout).cast())
        }
    }
}

impl Class {
    /// Add `subject`; false where it is there already, and where the class has
    /// had its share.
    fn enter(&self, subject: u64) -> bool {
        let count = self.head.load(Ordering::Relaxed) & COUNT_MASK;
        let Some(known) = self.subjects.get(..count as usize) else {
            return false;
        };
        let mark = mark(subject);
        if known
            .iter()
            .any(|held| held.load(Ordering::Relaxed) == mark)
        {
            return false;
        }
        // Counts one too many when there is no place, which is quicker to see
        // the next time.
        let count = self.head.fetch_add(1, Ordering::Relaxed) & COUNT_MASK;
        let place = self.subjects.get(count as usize);
        place
            .map(|place| place.store(mark, Ordering::Relaxed))
            .is_some()
    }
}

impl<const SETS: usize> Subjects<SETS> {
    fn set(&self, subject: u64) -> &Set {
        &self.0[subject as usize % SETS]
    }

    fn holds(&self, subject: u64) -> bool {
        let mark = mark(subject);
        let marks = &self.set(subject).marks;
        marks
            .iter()
            .any(|held| held.load(Ordering::Relaxed) == mark)
    }

    fn enter(&self, subject: u64) {
        let set = self.set(subject);
        let oldest = set.entered.fetch_add(1, Ordering::Relaxed) as usize % set.marks.len();
        set.marks[oldest].store(mark(subject), Ordering::Relaxed);
    }

    /// Remove `subject`; whether it was there.
    fn take(&self, subject: u64) -> bool {
        let mark = mark(subject);
        self.set(subject).marks.iter().any(|held| {
            held.load(Ordering::Relaxed) == mark
                && held
                    .compare_exchange(mark, 0, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
        })
    }
}

/// The half of `subject` that did not choose its place, never that of a free
/// one.
fn mark(subject: u64) -> u32 {
    (subject >> 32) as u32 | 1
}

/// `<log>.seen`, named when the log is opened: naming it allocates, which no
/// hook may do.
static PATH: OnceLock<CString> = OnceLock::new();

/// The log at `log` was opened. A table beside a `fresh` log is a left-over of
/// the log that was there before, and is removed.
pub fn attach(log: &[u8], fresh: bool) {
    let path = PATH.get_or_init(|| {
        let mut path = log.to_vec();
        path.extend_from_slice(b".seen");
        CString::new(path).unwrap_or_default()
    });
    if fresh {
        // SAFETY: a plain system call on a NUL-terminated path; raw, so no
        // hook of the shim's own sees it.
        unsafe { libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, path.as_ptr(), 0) };
    }
}

/// The table, mapped on the first call; `None` when no memory can be mapped.
pub fn table() -> Option<&'static Seen> {
    static TABLE: AtomicPtr<Seen> = AtomicPtr::new(std::ptr::null_mut());
    let mut table = TABLE.load(Ordering::Acquire);
    if table.is_null() {
        table = map_file().or_else(|| map(-1))?;
        if let Err(first) = TABLE.compare_exchange(
            std::ptr::null_mut(),
            table,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            // SAFETY: this call's own mapping, which nothing else refers to.
            unsafe { libc::syscall(libc::SYS_munmap, table, size_of::<Seen>()) };
            table = first;
        }
    }
    // SAFETY: a mapping of the table's size that is never unmapped, holding
    // only atomics, for which any content is valid.
    unsafe { table.as_ref() }
}

fn map_file() -> Option<*mut Seen> {
    let path = PATH.get()?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    // SAFETY: plain system calls on a NUL-terminated path and on the
    // descriptor this function owns.
    unsafe {
        let fd = libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            flags,
            0o644,
        ) as libc::c_int;
        if fd < 0 {
            return None;
        }
        // A file with holes would end the target with SIGBUS on a full disk.
        let reserved = libc::posix_fallocate(fd, 0, size_of::<Seen>() as libc::off_t) == 0;
        let mapped = reserved.then(|| map(fd)).flatten();
        libc::syscall(libc::SYS_close, fd);
        mapped
    }
}

/// Map a table: of the file `fd`, or of new memory for -1.
fn map(fd: libc::c_int) -> Option<*mut Seen> {
    let anonymous = if fd < 0 { libc::MAP_ANONYMOUS } else { 0 };
    // SAFETY: a new mapping; it is used only when the call succeeded.
    let mapped = unsafe {
        libc::syscall(
            libc::SYS_mmap,
            std::ptr::null_mut::<libc::c_void>(),
            size_of::<Seen>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | anonymous,
            libc::c_long::from(fd),
            0 as libc::c_long,
        )
    } as *mut libc::c_void;
    (mapped != libc::MAP_FAILED).then_some(mapped.cast())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_key::SinkClass;

    fn getenv(name: &str) -> EventKey {
        let mut key = EventKey::new(b"getenv");
        key.string(b"n", name.as_bytes());
        key.null(b"r");
        key
    }

    fn sink(event: &str, path: &str, tainted: bool, seen: &Seen) -> EventKey {
        let mut key = EventKey::new(event.as_bytes());
        key.string(b"p", path.as_bytes());
        key.settle_taint_by(seen, SinkClass::OpenPath, tainted);
        key
    }

    fn open(path: &str, tainted: bool, seen: &Seen) -> EventKey {
        sink("open", path, tainted, seen)
    }

    #[test]
    fn an_event_is_new_once() {
        let seen = Seen::boxed();
        assert!(seen.is_new(&getenv("HOME")));
        assert!(!seen.is_new(&getenv("HOME")));
        assert!(seen.is_new(&getenv("SHELL")));
    }

    /// A class with a new subject for every input neither fills the log nor
    /// keeps another class out of it.
    #[test]
    fn a_class_gets_a_share_of_subjects() {
        let seen = Seen::boxed();
        let logged = (0..100_000)
            .filter(|n| seen.is_new(&getenv(&format!("V{n}"))))
            .count();
        assert_eq!(logged, SUBJECTS_PER_CLASS);
        assert!(seen.is_new(&getenv("API_TOKEN")), "another class");
        assert!(seen.is_new(&open("V1", false, &seen)), "another class");
    }

    /// However many classes have had their share, one that comes late gets its
    /// own.
    #[test]
    fn a_class_that_comes_late_finds_room() {
        let seen = Seen::boxed();
        let logged = |api: usize, subjects: usize| {
            let subjects = (0..subjects).filter(|n| {
                let mut key = EventKey::new(b"fs_destroy");
                key.api(format!("api-{api}").as_bytes());
                key.string(b"p", n.to_string().as_bytes());
                seen.is_new(&key)
            });
            subjects.count()
        };
        for api in 0..500 {
            assert_eq!(logged(api, 100), SUBJECTS_PER_CLASS, "class {api}");
        }
        // And where there is none any more, the events are taken all the same.
        for api in 500..2_000 {
            assert!(logged(api, 2) == 2, "class {api}");
        }
    }

    /// bhf takes a subject for input-controlled that it saw tainted and never
    /// untainted, so the first untainted use of one it saw tainted is news,
    /// also when its class has had its share.
    #[test]
    fn the_first_untainted_use_of_a_logged_tainted_subject_is_new() {
        let seen = Seen::boxed();
        for n in 0..100 {
            seen.is_new(&open(&format!("/fixed/{n}"), false, &seen));
        }
        assert!(!seen.is_new(&open("/fixed/more", false, &seen)));
        assert!(seen.is_new(&open("/from/input", true, &seen)));
        assert!(seen.is_new(&open("/from/input", false, &seen)));
    }

    /// The log may hold a constant tainted from before this table was made, and
    /// only an untainted use tells bhf what it is. A constant comes again, and
    /// then finds room that names used once cannot have taken.
    #[test]
    fn a_constant_finds_room_among_many_names_used_once() {
        let seen = Seen::boxed();
        for n in 0..1_000 {
            seen.is_new(&open(&format!("/cache/{n}"), false, &seen));
        }
        let logged = (0..10).filter(|_| seen.is_new(&open("/etc/fixed", false, &seen)));
        assert_eq!(logged.count(), 1);
    }

    /// A target that makes a file with a new name for every input uses
    /// millions of names untainted. They neither make another seem to be one of
    /// them, nor push out what the target uses all the time.
    #[test]
    fn millions_of_untainted_names_hide_no_tainted_one() {
        let seen = Seen::boxed();
        let name = |n: u64| crate::event_key::mix(0x5bd1_e995, n);
        let constant = name(u64::MAX);
        for n in 0..3_000_000 {
            seen.note_untainted(name(n));
            if n % 10_000 == 0 {
                seen.note_untainted(constant);
            }
        }
        assert!(seen.was_untainted(constant));
        assert!(seen.was_untainted(name(2_999_999)));
        let others = (0..100_000).map(|n| name(1 << 32 | n));
        assert_eq!(others.filter(|name| seen.was_untainted(*name)).count(), 0);
    }

    #[test]
    fn a_logged_part_is_counted_once() {
        let seen = Seen::boxed();
        assert_eq!(seen.count_events(|from| Some((from + 100, 60))), Some(60));
        // Another process counts the same part, and goes on.
        let both = seen.count_events(|from| {
            assert_eq!(seen.count_events(|_| Some((from + 50, 20))), Some(80));
            Some((from + 50, 20))
        });
        assert_eq!(both, Some(80));
        assert_eq!(seen.count_events(|_| None), None);
        assert_eq!(seen.count_events(|from| Some((from, 0))), Some(80));
        assert_eq!(seen.read_to.load(Ordering::Relaxed), 150);
    }
}
