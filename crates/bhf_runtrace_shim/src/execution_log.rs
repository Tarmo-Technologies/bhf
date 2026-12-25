// SPDX-License-Identifier: Apache-2.0

//! Which executions the runtrace log holds.
//!
//! bhf reads the log while the harness runs, one execution's events at a time,
//! and once more as a whole, up to 16 MiB. A persistent harness writes that
//! much within minutes. Two things have to hold over a long run all the same:
//! the log says of an execution all or nothing, since an open whose close is
//! missing reads as a descriptor leak, and it still takes what the target does
//! for the first time after hours.
//!
//! So the log's size decides how an execution is logged, when its first event
//! comes. A small log takes every event as it happens. In a larger one an
//! execution is held in memory until one of its events is new to the log
//! ([`crate::seen`]), and is then written, what is held and what still comes;
//! one that ends before that leaves nothing. Some executions are written
//! whatever they hold, fewer the larger the log is, for what no single event
//! shows: a file left open, a path checked and then opened. In a large log only
//! the new events themselves are written, each by itself.
//!
//! Where the log holds a part of an execution, a [`CUT_LINE`] says that what
//! follows in that execution is missing.
//!
//! An execution begins when the harness publishes its input
//! ([`next_execution`]). Its end cannot be seen: nothing calls the shim then,
//! and bhf has read the log by the time the next input comes.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use crate::event_key::EventKey;
use crate::jsonl;
use crate::seen;

const MIB: u64 = 1024 * 1024;

/// Up to this size the log takes every event.
const EVERY_EVENT_BELOW: u64 = 8 * MIB;
/// Up to this one it takes whole executions.
const EXECUTIONS_BELOW: u64 = 14 * MIB;
/// And up to this one new events. bhf reads 16 MiB; the rest is for what
/// processes add between two looks at the size, and for the driver, which
/// writes its comparisons to the same file.
const EVENTS_BELOW: u64 = 15 * MIB;

/// Of the executions that hold nothing new, one in this many is logged at
/// first, and half as many after each [`SAMPLE_STEP`] the log has grown.
const SAMPLE_PERIOD: u64 = 64;
const SAMPLE_STEP: u64 = MIB / 4;

/// The most of one execution that is held.
const HELD_BYTES: usize = 1 << 20;

/// The event that says the rest of an execution is not in the log.
const CUT_LINE: &[u8] = b"{\"e\":\"log_cut\"}\n";

/// How the current execution is logged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Mode {
    /// It has no event yet.
    Undecided,
    /// Every event as it happens, in a log that takes all.
    Every,
    /// Held until an event is new.
    Held,
    /// Every event as it happens, in a log that takes some executions.
    Whole,
    /// New events by themselves.
    Single,
    /// Not at all: there is no log, or no room.
    Nothing,
}

impl Mode {
    const ALL: [Mode; 6] = [
        Mode::Undecided,
        Mode::Every,
        Mode::Held,
        Mode::Whole,
        Mode::Single,
        Mode::Nothing,
    ];

    /// How an execution is logged that begins in a log of `size` bytes.
    /// `executions` counts it and says how many came before.
    fn choose(size: u64, executions: impl FnOnce() -> u64) -> Self {
        if size < EVERY_EVENT_BELOW {
            Mode::Every
        } else if size < EXECUTIONS_BELOW {
            let period = SAMPLE_PERIOD << ((size - EVERY_EVENT_BELOW) / SAMPLE_STEP);
            if executions() % period == period - 1 {
                Mode::Whole
            } else {
                Mode::Held
            }
        } else if size < EVENTS_BELOW {
            Mode::Single
        } else {
            Mode::Nothing
        }
    }
}

static MODE: AtomicU8 = AtomicU8::new(Mode::Undecided as u8);

fn mode() -> Mode {
    match Mode::ALL[usize::from(MODE.load(Ordering::Acquire))] {
        Mode::Undecided => {
            let mode = log_size().map_or(Mode::Nothing, |size| {
                Mode::choose(size, || seen::table().map_or(0, seen::Seen::next_execution))
            });
            // Another thread's first event may have decided meanwhile.
            let decided = MODE.compare_exchange(
                Mode::Undecided as u8,
                mode as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            decided.map_or_else(|other| Mode::ALL[usize::from(other)], |_| mode)
        }
        mode => mode,
    }
}

fn set_mode(mode: Mode) {
    MODE.store(mode as u8, Ordering::Release);
}

/// The harness published the next input: what happens from now on is another
/// execution. What is held of the last one held nothing new.
pub fn next_execution() {
    // So that a signal handler that reaches a hook meanwhile does not wait for
    // the lock this thread has.
    let _guard = crate::reentrancy::HookGuard::acquire();
    if MODE.load(Ordering::Acquire) == Mode::Held as u8 {
        with_held(|held| held.len = 0);
    }
    set_mode(Mode::Undecided);
}

/// What an event has to come with to be logged in the current execution.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wanted {
    Nothing,
    Line,
    /// The line and the event's [`EventKey`].
    LineAndKey,
}

pub fn wanted() -> Wanted {
    match mode() {
        Mode::Nothing | Mode::Undecided => Wanted::Nothing,
        Mode::Every => Wanted::Line,
        Mode::Held | Mode::Whole | Mode::Single => Wanted::LineAndKey,
    }
}

/// Whether the log takes comparisons: while it is small enough for every event.
/// They belong to no execution, and there are too many of them for a log that
/// has to choose.
pub fn takes_comparisons() -> bool {
    mode() == Mode::Every && log_size().is_some_and(|size| size < EVERY_EVENT_BELOW)
}

/// Log one event of the current execution: `line`, with its newline. An event
/// without a `key` was begun when none was wanted, and is not new.
pub fn append(line: &[u8], key: Option<&EventKey>) {
    match mode() {
        Mode::Every => write_or_cut(line),
        Mode::Whole => {
            is_new(key);
            write_or_cut(line);
        }
        Mode::Held => hold(line, is_new(key)),
        Mode::Single if is_new(key) => write_single(line),
        Mode::Single | Mode::Undecided | Mode::Nothing => {}
    }
}

fn is_new(key: Option<&EventKey>) -> bool {
    key.zip(seen::table())
        .is_some_and(|(key, seen)| seen.is_new(key))
}

fn hold(line: &[u8], new: bool) {
    with_held(|held| {
        match mode() {
            Mode::Held => {}
            // Another thread's event was new, and what was held is written.
            Mode::Every | Mode::Whole => return write_or_cut(line),
            Mode::Single if new => return write_single(line),
            Mode::Single | Mode::Undecided | Mode::Nothing => return,
        }
        if !held.push(line) {
            held.len = 0;
            set_mode(Mode::Single);
            if new {
                write_single(line);
            }
        } else if new {
            // Looked at again: other processes write the log too.
            let size = look_at_size().unwrap_or(u64::MAX);
            if size.saturating_add(held.len as u64) <= EXECUTIONS_BELOW {
                write(&held.bytes[..held.len]);
                set_mode(Mode::Whole);
            } else {
                set_mode(Mode::Single);
                write_single(line);
            }
            held.len = 0;
        }
    });
}

/// Write an event of an execution that is written as it happens; where the log
/// has no room left for that, say that the rest is missing.
fn write_or_cut(line: &[u8]) {
    if log_size().is_some_and(|size| size + line.len() as u64 <= EXECUTIONS_BELOW) {
        write(line);
    } else {
        write(CUT_LINE);
        set_mode(Mode::Single);
    }
}

/// Write an event without the ones around it.
fn write_single(line: &[u8]) {
    let mut both = [0u8; jsonl::EVENT_BUFFER_SIZE + CUT_LINE.len()];
    let Some(space) = both.get_mut(..line.len() + CUT_LINE.len()) else {
        return;
    };
    space[..line.len()].copy_from_slice(line);
    space[line.len()..].copy_from_slice(CUT_LINE);
    if look_at_size().is_some_and(|size| size + space.len() as u64 <= EVENTS_BELOW) {
        write(space);
    }
}

fn write(bytes: &[u8]) {
    jsonl::append(bytes);
    WRITTEN.fetch_add(bytes.len() as u64, Ordering::Relaxed);
}

/// The log's size when this process last looked, and what it wrote since.
static SIZE: AtomicU64 = AtomicU64::new(UNKNOWN);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
const UNKNOWN: u64 = u64::MAX;
/// How much a process writes before it looks again.
const LOOK_AFTER: u64 = 64 * 1024;

/// About the log's size, `None` without a log.
fn log_size() -> Option<u64> {
    let (size, written) = (
        SIZE.load(Ordering::Relaxed),
        WRITTEN.load(Ordering::Relaxed),
    );
    if size == UNKNOWN || written >= LOOK_AFTER {
        look_at_size()
    } else {
        Some(size + written)
    }
}

/// The log's size now.
fn look_at_size() -> Option<u64> {
    let size = jsonl::log_len()?;
    SIZE.store(size, Ordering::Relaxed);
    WRITTEN.store(0, Ordering::Relaxed);
    Some(size)
}

/// The events of the current execution while it is [`Mode::Held`]. Not on the
/// heap: a hook may run inside the allocator. Pages never used cost nothing.
struct Held<const N: usize = HELD_BYTES> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Held<N> {
    /// Add `line`, or nothing where it does not fit.
    fn push(&mut self, line: &[u8]) -> bool {
        let Some(space) = self.bytes.get_mut(self.len..self.len + line.len()) else {
            return false;
        };
        space.copy_from_slice(line);
        self.len += line.len();
        true
    }
}

struct Shared(UnsafeCell<Held>);
// SAFETY: only `with_held` reaches the content, one thread at a time.
unsafe impl Sync for Shared {}

static HELD: Shared = Shared(UnsafeCell::new(Held {
    bytes: [0; HELD_BYTES],
    len: 0,
}));
static LOCKED: AtomicBool = AtomicBool::new(false);

/// Run `f` on what is held, one thread at a time.
///
/// Not a `Mutex`: a child forked while another thread had the lock must be
/// able to free it. A holder needs microseconds. One that has not let go after
/// about a second is taken for a thread that no longer exists.
fn with_held<R>(f: impl FnOnce(&mut Held) -> R) -> R {
    const YIELDS: u32 = 64;
    const NAPS: u32 = 1000;
    let mut waits = 0;
    while LOCKED.swap(true, Ordering::Acquire) && waits < YIELDS + NAPS {
        wait(waits >= YIELDS);
        waits += 1;
    }
    // SAFETY: the lock makes this the only reference.
    let result = f(unsafe { &mut *HELD.0.get() });
    LOCKED.store(false, Ordering::Release);
    result
}

/// Let another thread run, for a millisecond when `nap`. Raw system calls: the
/// scheduler hooks are not to take the shim's own waiting for the target's.
fn wait(nap: bool) {
    let millisecond = libc::timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    // SAFETY: plain system calls; the time is read before the call returns.
    unsafe {
        if nap {
            let rest = std::ptr::null_mut::<libc::timespec>();
            libc::syscall(libc::SYS_nanosleep, &millisecond, rest);
        } else {
            libc::syscall(libc::SYS_sched_yield);
        }
    }
}

/// A forked child has its own copy of what the parent holds. The parent may
/// still write it, so the child does not; and the threads of the parent are
/// not there to let go of the lock. A server's children each start from the
/// parent's idea of the log's size, so they look for themselves.
extern "C" fn start_child() {
    // SAFETY: the child has one thread.
    unsafe { (*HELD.0.get()).len = 0 };
    LOCKED.store(false, Ordering::Release);
    SIZE.store(UNKNOWN, Ordering::Relaxed);
}

#[used]
#[link_section = ".init_array"]
static REGISTER_FORK_HANDLER: extern "C" fn() = register_fork_handler;

extern "C" fn register_fork_handler() {
    // SAFETY: registers a handler that allocates nothing and takes no lock.
    unsafe {
        libc::pthread_atfork(None, None, Some(start_child));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choices(size: u64, executions: u64) -> Vec<Mode> {
        (0..executions)
            .map(|before| Mode::choose(size, || before))
            .collect()
    }

    fn samples(size: u64) -> usize {
        let modes = choices(size, 1 << 16);
        modes.iter().filter(|mode| **mode == Mode::Whole).count()
    }

    #[test]
    fn the_size_of_the_log_decides_how_an_execution_is_logged() {
        assert_eq!(choices(0, 2), [Mode::Every; 2]);
        assert_eq!(choices(8 * MIB - 1, 2), [Mode::Every; 2]);
        assert_eq!(choices(8 * MIB, 2), [Mode::Held; 2]);
        assert_eq!(choices(14 * MIB - 1, 2), [Mode::Held; 2]);
        assert_eq!(choices(14 * MIB, 2), [Mode::Single; 2]);
        assert_eq!(choices(15 * MIB, 2), [Mode::Nothing; 2]);
    }

    #[test]
    fn samples_grow_rarer_as_the_log_fills() {
        assert_eq!(samples(8 * MIB), 1024);
        assert_eq!(samples(8 * MIB + SAMPLE_STEP), 512);
        assert_eq!(samples(10 * MIB), 4);
        assert_eq!(samples(14 * MIB - 1), 0);
    }

    #[test]
    fn what_does_not_fit_is_not_held_in_part() {
        let mut held = Held {
            bytes: [0; 8],
            len: 0,
        };
        assert!(held.push(b"first\n"));
        assert!(!held.push(b"two"));
        assert_eq!(held.len, 6);
        assert!(held.push(b"2\n"));
        assert_eq!(held.bytes, *b"first\n2\n");
        assert!(!held.push(b"3"));
    }
}
