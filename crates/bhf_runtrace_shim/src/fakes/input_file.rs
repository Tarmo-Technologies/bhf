// SPDX-License-Identifier: Apache-2.0

//! The current input of a process that cannot call
//! [`bhf_shim_set_fuzz_input`](super::fuzz_input::bhf_shim_set_fuzz_input).
//!
//! An interpreter's driver (Python, Perl, Ruby, Lua, PHP) runs its inputs one
//! after the other in one process, and leaves each where the shim finds it.
//! `BHF_SHIM_INPUT_FILE` says that it does. The shim then makes a file in
//! memory as it is loaded, maps it, and names its descriptor in
//! `BHF_SHIM_INPUT_FD`, so that looking for a new input costs one load. The
//! driver writes to that file
//!
//! | at | what |
//! |---|---|
//! | 0 | the number of the current input, from 1; 0 while there is none |
//! | 16 MiB | the last input with an even number: its length, then its bytes |
//! | 32 MiB | the last input with an odd number, likewise |
//!
//! with numbers and lengths of 64 bits in the machine's byte order. It writes
//! an input first and its number after it. So the number always names a whole
//! input, which stays as it is until the one after the next.
//!
//! The driver does not tell the shim that an input begins. The first hook that
//! runs for it sees the new number, and starts over what belongs to one input
//! ([`follow`]).
//!
//! A driver that does not know the descriptor, of a harness that another
//! version of bhf made, writes its inputs to a file on disk, and so does bhf
//! for a service of the session lane ([`path`]). There every look for a new
//! input is a system call, so only a sink check looks ([`refresh_from_disk`]),
//! too late to start anything over, and one of the same length within the same
//! clock tick goes unnoticed.

use std::ffi::{CStr, CString};
use std::sync::atomic::{fence, AtomicPtr, AtomicU64, Ordering};
use std::sync::OnceLock;

use super::fuzz_input;
use crate::own_lock::OwnLock;

const BASE_VARIABLE: &str = "BHF_SHIM_INPUT_FILE";
const SHARED_VARIABLE: &str = "BHF_SHIM_INPUT_FILE_SHARED";
const DESCRIPTOR_VARIABLE: &str = "BHF_SHIM_INPUT_FD";

/// The room for one input and its length.
const PLACE_BYTES: usize = 16 << 20;
const LENGTH_BYTES: usize = std::mem::size_of::<u64>();
/// The most of one input that the shim takes.
const MAX_INPUT_BYTES: usize = PLACE_BYTES - LENGTH_BYTES;
const FILE_BYTES: usize = 3 * PLACE_BYTES;

/// Begin the driver's current input, unless it has begun.
///
/// A hook calls this before it uses or changes anything that starts over with
/// an input, and before it takes a lock that this needs. Hooks run in signal
/// handlers and allocators too, so it allocates nothing and leaves `errno`
/// alone.
pub fn follow() {
    if let Some(file) = DriverFile::mapped() {
        if file.number() != BEGUN.load(Ordering::Acquire) {
            begin(file);
        }
    }
}

/// The number of the input that has begun.
static BEGUN: AtomicU64 = AtomicU64::new(0);
/// For one thread to begin an input. Another one waits until it has begun, and
/// a call that comes from the beginning itself goes on.
static BEGINNING: OwnLock<()> = OwnLock::new(());

#[cold]
fn begin(file: DriverFile) {
    let _errno = crate::jsonl::ErrnoKept::now();
    BEGINNING.with(|()| {
        if file.number() != BEGUN.load(Ordering::Relaxed) {
            let number = file.read(fuzz_input::begin_input);
            BEGUN.store(number, Ordering::Release);
        }
    });
}

/// A forked child may begin an input although a thread of its parent did.
pub(crate) fn start_child() {
    BEGINNING.free_in_child();
    LAST_ON_DISK.free_in_child();
}

/// The mapping of the file the driver writes to.
#[derive(Clone, Copy)]
struct DriverFile {
    /// `FILE_BYTES` readable bytes that stay mapped.
    start: *const u8,
}

static MAPPED: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

impl DriverFile {
    fn mapped() -> Option<Self> {
        let start = MAPPED.load(Ordering::Acquire).cast_const();
        (!start.is_null()).then_some(Self { start })
    }

    fn number(self) -> u64 {
        // SAFETY: the mapping starts on a page, and is only written as
        // atomically as the machine writes eight bytes.
        unsafe { &*self.start.cast::<AtomicU64>() }.load(Ordering::Acquire)
    }

    /// The place of input `number`, which has it while that is the current one.
    fn place(self, number: u64) -> *const u8 {
        // SAFETY: 1 or 2 places from the start of a mapping of 3.
        unsafe { self.start.add((1 + (number % 2) as usize) * PLACE_BYTES) }
    }

    /// Hand the current input to `take` and return its number. `take` is
    /// called again when the driver has gone on meanwhile, which it does while
    /// something the target left behind still runs. The driver needs longer
    /// for an input than this does, so this comes to an end.
    fn read(self, mut take: impl FnMut(&[u8])) -> u64 {
        loop {
            let number = self.number();
            let place = self.place(number);
            // SAFETY: the place is mapped, starts on a page, and is at least
            // as long as the slice. What it holds is of use only if the number
            // below is still the same.
            take(unsafe {
                let length = (*place.cast::<AtomicU64>()).load(Ordering::Relaxed);
                let length = length.min(MAX_INPUT_BYTES as u64) as usize;
                std::slice::from_raw_parts(place.add(LENGTH_BYTES), length)
            });
            fence(Ordering::Acquire);
            if self.number() == number {
                return number;
            }
        }
    }
}

#[used]
#[link_section = ".init_array"]
static MAKE_FILE_AT_LOAD: extern "C" fn() = make_file_at_load;

/// Make the file before the driver looks for it. A process that the target
/// starts gets one as well, which nobody writes to.
extern "C" fn make_file_at_load() {
    if base().is_none() || is_shared() {
        return;
    }
    let _errno = crate::jsonl::ErrnoKept::now();
    let _guard = crate::reentrancy::HookGuard::acquire();
    if let Some((descriptor, start)) = make_file(FILE_BYTES) {
        MAPPED.store(start, Ordering::Release);
        std::env::set_var(DESCRIPTOR_VARIABLE, descriptor.to_string());
    } else {
        // It is the descriptor of the program that this one replaced.
        std::env::remove_var(DESCRIPTOR_VARIABLE);
    }
}

/// A file of `size` bytes in memory, and the shim's mapping of it. It takes no
/// memory before it is written to.
fn make_file(size: usize) -> Option<(libc::c_int, *mut u8)> {
    if !file_may_have(size) {
        return None;
    }
    let name = c"bhf_input".as_ptr();
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: a plain system call with a NUL-terminated name.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name, flags) };
    let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0)?;
    // SAFETY: `fd` is this function's own, and the mapping is a new one. With
    // the size sealed no read of it can fault.
    unsafe {
        let sized = libc::ftruncate(fd, size as libc::off_t) == 0
            && libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) == 0;
        if sized {
            let (access, shared) = (libc::PROT_READ, libc::MAP_SHARED);
            let start = libc::mmap(std::ptr::null_mut(), size, access, shared, fd, 0);
            if start != libc::MAP_FAILED {
                return Some((fd, start.cast()));
            }
        }
        libc::close(fd);
    }
    None
}

/// Whether the process may have a file of `size` bytes. One that may not is
/// killed for trying.
fn file_may_have(size: usize) -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a writable `struct rlimit`.
    let known = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } == 0;
    known && limit.rlim_cur >= size as libc::rlim_t
}

fn base() -> Option<std::ffi::OsString> {
    std::env::var_os(BASE_VARIABLE).filter(|base| !base.is_empty())
}

fn is_shared() -> bool {
    std::env::var_os(SHARED_VARIABLE).is_some_and(|shared| shared == "1")
}

/// The input's file on disk, `<BHF_SHIM_INPUT_FILE>.<pid>`. One per process:
/// bhf runs fresh processes beside the persistent one, and a shared file would
/// be rewritten under another process's read, and give it the other's input.
/// Resolved as the shim is loaded, in the driver's process: the driver may fork
/// a command it runs, whose exec the shim matches against the same input.
///
/// With `BHF_SHIM_INPUT_FILE_SHARED=1` the file is the one named, for every
/// process (#364): a service the session lane drives handles one session at a
/// time, whichever of its processes runs the command, and bhf writes the
/// session in flight there.
pub fn path() -> Option<&'static CStr> {
    static PATH: OnceLock<Option<CString>> = OnceLock::new();
    PATH.get_or_init(|| {
        use std::os::unix::ffi::OsStringExt;
        let mut path = base()?.into_vec();
        if !is_shared() {
            path.push(b'.');
            path.extend_from_slice(std::process::id().to_string().as_bytes());
        }
        CString::new(path).ok()
    })
    .as_deref()
}

/// What changes when the file on disk is written: inode, size, and time in
/// seconds and nanoseconds.
type Version = (u64, i64, i64, i64);

/// The version of the file on disk that is the current input.
static LAST_ON_DISK: OwnLock<Option<Version>> = OwnLock::new(None);

/// Make the input in the file on disk the current one, for a driver that
/// leaves its inputs there. A sink check calls this right before it needs the
/// input. The file is read again only when its version changed, so a check on
/// an input already read costs one `newfstatat`. Raw system calls, so no hook
/// of the shim's own sees them.
pub fn refresh_from_disk() {
    if DriverFile::mapped().is_some_and(|file| file.number() != 0) {
        return;
    }
    let Some(path) = path() else {
        return;
    };
    LAST_ON_DISK.with(|last| {
        let version = version_of(path);
        if version.is_none() || version == *last {
            return;
        }
        fuzz_input::replace_current(|current| {
            crate::execution_log::next_execution();
            if with_file(path, |input| current.store(input)) {
                *last = version;
            }
        });
    });
}

fn version_of(path: &CStr) -> Option<Version> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let (call, here) = (libc::SYS_newfstatat, libc::AT_FDCWD);
    // SAFETY: the path is NUL-terminated and `stat` a writable `struct stat`,
    // which the call fills when it returns 0.
    unsafe {
        let result = libc::syscall(call, here, path.as_ptr(), stat.as_mut_ptr(), 0);
        (result == 0).then(|| {
            let stat = stat.assume_init();
            (stat.st_ino, stat.st_size, stat.st_mtime, stat.st_mtime_nsec)
        })
    }
}

/// Hand the content of the file to `take`, as much as the shim takes of an
/// input. False, without having called it, when the file cannot be read.
fn with_file(path: &CStr, take: impl FnOnce(&[u8])) -> bool {
    let flags = libc::O_RDONLY | libc::O_CLOEXEC;
    // SAFETY: plain system calls on a NUL-terminated path and on a descriptor
    // of this function's own; the mapping is read only while it is mapped.
    unsafe {
        let fd = libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path.as_ptr(), flags);
        if fd < 0 {
            return false;
        }
        let mut stat: libc::stat = std::mem::zeroed();
        let known = libc::syscall(libc::SYS_fstat, fd, &mut stat) == 0;
        let len = (stat.st_size.max(0) as usize).min(MAX_INPUT_BYTES);
        let mut taken = known;
        if known && len == 0 {
            take(&[]);
        } else if known {
            let mapped = libc::syscall(
                libc::SYS_mmap,
                std::ptr::null_mut::<libc::c_void>(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                // As wide as the kernel reads it: a 32-bit zero on the stack
                // leaves half of the offset to chance.
                0 as libc::off_t,
            ) as *mut libc::c_void;
            taken = mapped != libc::MAP_FAILED;
            if taken {
                take(std::slice::from_raw_parts(mapped.cast(), len));
                libc::syscall(libc::SYS_munmap, mapped, len);
            }
        }
        libc::syscall(libc::SYS_close, fd);
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A driver's side of the file, in memory of the test's own.
    struct Driver {
        start: usize,
        inputs: u64,
    }

    impl Driver {
        fn new() -> Self {
            let access = libc::PROT_READ | libc::PROT_WRITE;
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let nowhere = std::ptr::null_mut();
            // SAFETY: a new mapping, which the test leaves to the process.
            let start = unsafe { libc::mmap(nowhere, FILE_BYTES, access, flags, -1, 0) };
            assert_ne!(start, libc::MAP_FAILED);
            Self {
                start: start as usize,
                inputs: 0,
            }
        }

        fn file(&self) -> DriverFile {
            DriverFile {
                start: self.start as *const u8,
            }
        }

        fn write(&self, at: usize, bytes: &[u8]) {
            assert!(at + bytes.len() <= FILE_BYTES);
            let to = (self.start + at) as *mut u8;
            // SAFETY: inside the mapping, which nothing else writes.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len()) };
        }

        /// Write the next input, and not its number yet.
        fn write_next(&mut self, input: &[u8]) {
            self.inputs += 1;
            let place = (1 + self.inputs as usize % 2) * PLACE_BYTES;
            self.write(place, &(input.len() as u64).to_ne_bytes());
            self.write(place + LENGTH_BYTES, input);
        }

        fn write_number(&self) {
            fence(Ordering::Release);
            // SAFETY: as in `write`.
            unsafe { &*(self.start as *const AtomicU64) }.store(self.inputs, Ordering::Release);
        }
    }

    fn read(file: DriverFile) -> (u64, Vec<u8>) {
        let mut taken = Vec::new();
        let number = file.read(|input| taken = input.to_vec());
        (number, taken)
    }

    #[test]
    fn an_input_counts_once_its_number_is_there() {
        let mut driver = Driver::new();
        assert_eq!(driver.file().number(), 0);
        for (number, input) in [(1, "first"), (2, "the second"), (3, "3")] {
            let before = read(driver.file());
            driver.write_next(input.as_bytes());
            assert_eq!(read(driver.file()), before, "input {number} is half there");
            driver.write_number();
            assert_eq!(read(driver.file()), (number, input.into()));
        }
    }

    #[test]
    fn a_length_beyond_the_place_is_not_believed() {
        let mut driver = Driver::new();
        driver.write_next(b"input");
        let place = (1 + 1) * PLACE_BYTES;
        driver.write(place, &u64::MAX.to_ne_bytes());
        driver.write_number();
        let (_, input) = read(driver.file());
        assert_eq!(input.len(), MAX_INPUT_BYTES);
        assert!(input.starts_with(b"input\0"));
    }

    /// A reader beside a driver that goes on gets whole inputs only.
    #[test]
    fn no_two_inputs_are_mixed() {
        const INPUTS: u64 = 3000;
        fn input(number: u64) -> Vec<u8> {
            vec![number as u8; 1000 + (number * 7919 % 60_000) as usize]
        }
        let mut driver = Driver::new();
        driver.write_next(&input(1));
        driver.write_number();
        let file = driver.start;
        let reader = std::thread::spawn(move || {
            let file = DriverFile {
                start: file as *const u8,
            };
            let mut seen = 0;
            loop {
                let (number, taken) = read(file);
                assert!(taken == input(number), "input {number} is not whole");
                seen += 1;
                if number == INPUTS {
                    return seen;
                }
            }
        });
        while driver.inputs < INPUTS {
            let next = input(driver.inputs + 1);
            driver.write_next(&next);
            driver.write_number();
        }
        assert!(reader.join().unwrap() > 0);
    }

    #[test]
    fn the_file_is_there_to_be_written_and_keeps_its_size() {
        let (fd, start) = make_file(1 << 16).expect("the file");
        // SAFETY: the descriptor and the mapping are this test's own.
        unsafe {
            let bytes = 7u64.to_ne_bytes();
            assert_eq!(libc::pwrite(fd, bytes.as_ptr().cast(), 8, 0), 8);
            assert_eq!(start.cast::<u64>().read_volatile(), 7);
            assert_eq!(libc::ftruncate(fd, 0), -1);
            libc::munmap(start.cast(), 1 << 16);
            libc::close(fd);
        }
    }
}
