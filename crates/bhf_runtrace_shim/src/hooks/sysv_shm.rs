// SPDX-License-Identifier: Apache-2.0

//! System V shared memory (`shmget`, `shmat`, `shmdt`, `shmctl`) in a faking
//! pass (#438).
//!
//! As with `shm_open` ([`crate::hooks::mem`]) a segment is memory of this
//! process alone, so there is no foreign writer. It shows the current input
//! where a peer would have written ([`crate::fakes::input_pages`]).
//!
//! The target may keep an id or a pointer for the whole run, so no segment is
//! ever taken from it: ids do not repeat, and a removed segment stays until
//! its last detach. A segment starts over only for an input that asks for it
//! by its key after an earlier one made it and let go of it.

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::missing_transmute_annotations)]

use std::sync::atomic::{AtomicBool, Ordering};

use crate::dlsym::ResolvedFn;
use crate::fakes::fuzz_input::input_number;
use crate::fakes::input_pages::{unmap, InputPages, InputView};
use crate::fakes::mode::{self, Mode};
use crate::hooks::mem::{log_shm, restore_errno, save_errno};
use crate::own_lock::OwnLock;
use crate::reentrancy::HookGuard;

static REAL_SHMGET: ResolvedFn = ResolvedFn::new(b"shmget\0");
static REAL_SHMAT: ResolvedFn = ResolvedFn::new(b"shmat\0");
static REAL_SHMDT: ResolvedFn = ResolvedFn::new(b"shmdt\0");
static REAL_SHMCTL: ResolvedFn = ResolvedFn::new(b"shmctl\0");

/// The first id, above those a kernel gives out.
const FIRST_ID: libc::c_int = 0x4756_0000;
/// The most segments at a time. A target that removes none gets `ENOSPC` from
/// then on, as it would from the kernel, whose segments would outlive the
/// process.
const MAX_SEGMENTS: usize = 256;
/// What the shim's fakes call the content of a segment.
const RESOURCE: &[u8] = b"sysv";

#[derive(Clone, Copy)]
struct Segment {
    id: libc::c_int,
    /// `IPC_PRIVATE` when no key leads to it.
    key: libc::key_t,
    memory: usize,
    size: usize,
    attached: libc::shmatt_t,
    removed: bool,
    /// The input that made it, by number; 0 before the first one.
    input: u64,
}

impl Segment {
    /// Whether an earlier input made this and nothing uses it now. What the
    /// target made before the first input is part of how it starts.
    fn is_left_over(&self) -> bool {
        self.attached == 0 && self.input != 0 && self.input != input_number()
    }
}

struct Segments {
    slots: [Option<Segment>; MAX_SEGMENTS],
    /// How many there have been.
    made: u32,
    pages: InputPages,
}

static SEGMENTS: OwnLock<Segments> = OwnLock::new(Segments {
    slots: [None; MAX_SEGMENTS],
    made: 0,
    pages: InputPages::NONE,
});
/// Whether there has been a segment.
static IN_USE: AtomicBool = AtomicBool::new(false);

impl Segments {
    /// The id for `key`, or the `errno` that `shmget` fails with.
    fn get(&mut self, key: libc::key_t, size: usize) -> Result<libc::c_int, libc::c_int> {
        let mut segments = self.slots.iter_mut().flatten();
        let Some(segment) = segments.find(|s| key != libc::IPC_PRIVATE && s.key == key) else {
            return self.make(key, size.max(1));
        };
        if segment.is_left_over() {
            let size = size.max(segment.size);
            let memory = self.pages.map(size).ok_or(libc::ENOMEM)?;
            unmap(segment.memory, segment.size);
            (segment.memory, segment.size) = (memory, size);
            segment.input = input_number();
        }
        if size > segment.size {
            return Err(libc::EINVAL);
        }
        Ok(segment.id)
    }

    fn make(&mut self, key: libc::key_t, size: usize) -> Result<libc::c_int, libc::c_int> {
        let free = self.slots.iter().position(Option::is_none);
        let free = free.ok_or(libc::ENOSPC)?;
        let memory = self.pages.map(size).ok_or(libc::ENOMEM)?;
        let id = self.new_id();
        self.slots[free] = Some(Segment {
            id,
            key,
            memory,
            size,
            attached: 0,
            removed: false,
            input: input_number(),
        });
        IN_USE.store(true, Ordering::Relaxed);
        Ok(id)
    }

    /// Each id once, and when all have been used, one that no segment has.
    fn new_id(&mut self) -> libc::c_int {
        loop {
            let id = FIRST_ID + (self.made % (libc::c_int::MAX - FIRST_ID) as u32) as libc::c_int;
            self.made = self.made.wrapping_add(1);
            if self.find(id).is_none() {
                return id;
            }
        }
    }

    fn find(&mut self, id: libc::c_int) -> Option<&mut Segment> {
        let mut segments = self.slots.iter_mut().flatten();
        segments.find(|segment| segment.id == id)
    }

    fn attach(&mut self, id: libc::c_int) -> Option<usize> {
        let segment = self.find(id)?;
        segment.attached += 1;
        Some(segment.memory)
    }

    /// Whether a segment was attached at `memory`.
    fn detach(&mut self, memory: usize) -> bool {
        let mut segments = self.slots.iter_mut().flatten();
        let Some(segment) = segments.find(|s| s.memory == memory && s.attached > 0) else {
            return false;
        };
        segment.attached -= 1;
        self.free_removed();
        true
    }

    /// What `shmctl` is asked about, removed if `command` says so.
    fn control(&mut self, id: libc::c_int, command: libc::c_int) -> Option<Segment> {
        let segment = self.find(id)?;
        if command == libc::IPC_RMID {
            segment.removed = true;
            segment.key = libc::IPC_PRIVATE;
        }
        let segment = *segment;
        self.free_removed();
        Some(segment)
    }

    fn free_removed(&mut self) {
        for slot in &mut self.slots {
            if let Some(segment) = slot.take_if(|s| s.removed && s.attached == 0) {
                unmap(segment.memory, segment.size);
            }
        }
    }
}

/// Run `f` on the segments. `None` in a signal handler that interrupted
/// another use of them.
fn with_segments<R>(f: impl FnOnce(&mut Segments) -> R) -> Option<R> {
    crate::fakes::input_file::follow();
    // Of the calls `f` makes none is the target's.
    let _guard = HookGuard::acquire();
    SEGMENTS.with(f)
}

/// A forked child may use its segments although a thread of its parent did.
pub(crate) fn start_child() {
    SEGMENTS.free_in_child();
}

fn show_input(view: Option<InputView>) {
    if let Some(view) = view {
        view.show_input(RESOURCE);
    }
}

/// The harness published another input: show it wherever the target kept a
/// segment.
pub fn reset_for_input() {
    if IN_USE.load(Ordering::Relaxed) && mode::current() == Mode::FuzzDriven {
        show_input(with_segments(|segments| segments.pages.view()).flatten());
    }
}

fn is_ours(id: libc::c_int) -> bool {
    id >= FIRST_ID && mode::current().is_faking()
}

fn log(event: &[u8], id: libc::c_int, virtualized: bool) {
    log_shm(event, RESOURCE, i64::from(id), virtualized);
}

fn fail(errno: libc::c_int) -> libc::c_int {
    restore_errno(errno);
    -1
}

#[no_mangle]
pub unsafe extern "C" fn shmget(
    key: libc::key_t,
    size: libc::size_t,
    shmflg: libc::c_int,
) -> libc::c_int {
    if mode::current().is_faking() {
        let made = with_segments(|segments| (segments.get(key, size), segments.pages.view()));
        let (id, view) = made.unwrap_or((Err(libc::ENOMEM), None));
        return match id {
            Ok(id) => {
                show_input(view);
                log(b"shmget", id, true);
                id
            }
            Err(errno) => fail(errno),
        };
    }
    let real = REAL_SHMGET.ptr() as *const ();
    if real.is_null() {
        return fail(libc::ENOSYS);
    }
    let real: unsafe extern "C" fn(libc::key_t, libc::size_t, libc::c_int) -> libc::c_int =
        std::mem::transmute(real);
    let result = real(key, size, shmflg);
    let saved = save_errno();
    log(b"shmget", result, false);
    restore_errno(saved);
    result
}

#[no_mangle]
pub unsafe extern "C" fn shmat(
    shmid: libc::c_int,
    shmaddr: *const libc::c_void,
    shmflg: libc::c_int,
) -> *mut libc::c_void {
    let failed = usize::MAX as *mut libc::c_void;
    if is_ours(shmid) {
        let Some(memory) = with_segments(|segments| segments.attach(shmid)).flatten() else {
            fail(libc::EINVAL);
            return failed;
        };
        log(b"shmat", shmid, true);
        return memory as *mut libc::c_void;
    }
    let real = REAL_SHMAT.ptr() as *const ();
    if real.is_null() {
        fail(libc::ENOSYS);
        return failed;
    }
    let real: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_void,
        libc::c_int,
    ) -> *mut libc::c_void = std::mem::transmute(real);
    real(shmid, shmaddr, shmflg)
}

#[no_mangle]
pub unsafe extern "C" fn shmdt(shmaddr: *const libc::c_void) -> libc::c_int {
    if IN_USE.load(Ordering::Relaxed)
        && with_segments(|segments| segments.detach(shmaddr as usize)) == Some(true)
    {
        log(b"shmdt", 0, true);
        return 0;
    }
    let real = REAL_SHMDT.ptr() as *const ();
    if real.is_null() {
        return fail(libc::ENOSYS);
    }
    let real: unsafe extern "C" fn(*const libc::c_void) -> libc::c_int = std::mem::transmute(real);
    real(shmaddr)
}

#[no_mangle]
pub unsafe extern "C" fn shmctl(
    shmid: libc::c_int,
    cmd: libc::c_int,
    buf: *mut libc::shmid_ds,
) -> libc::c_int {
    if is_ours(shmid) {
        let segment = with_segments(|segments| segments.control(shmid, cmd));
        let Some(segment) = segment.flatten() else {
            return fail(libc::EINVAL);
        };
        if cmd == libc::IPC_STAT && !buf.is_null() {
            std::ptr::write_bytes(buf, 0, 1);
            (*buf).shm_segsz = segment.size as _;
            (*buf).shm_nattch = segment.attached;
        }
        log(b"shmctl", shmid, true);
        return 0;
    }
    let real = REAL_SHMCTL.ptr() as *const ();
    if real.is_null() {
        return fail(libc::ENOSYS);
    }
    let real: unsafe extern "C" fn(libc::c_int, libc::c_int, *mut libc::shmid_ds) -> libc::c_int =
        std::mem::transmute(real);
    real(shmid, cmd, buf)
}
