// SPDX-License-Identifier: Apache-2.0

//! open / openat / close / stat / access / readlink interceptors.
//! Each calls the real libc function via dlsym(RTLD_NEXT), records
//! JSONL events for audited missing paths and fd lifecycle edges, and
//! returns the original result + errno to the caller unchanged.
//!
//! Safety: every #[no_mangle] extern "C" fn here is invoked by the
//! dynamic linker as a libc symbol. The caller-supplied pointers
//! must satisfy the matching libc function's contract — we forward
//! them unchanged to the real implementation.

#![allow(clippy::missing_safety_doc)]
#![allow(clippy::missing_transmute_annotations)]

use crate::dlsym::ResolvedFn;
use crate::fd_set::FdSet;
use crate::jsonl::Builder;
use crate::policy::should_audit_path;
use crate::reentrancy::HookGuard;
use std::ffi::CStr;

static REAL_OPEN: ResolvedFn = ResolvedFn::new(b"open\0");
static REAL_OPENAT: ResolvedFn = ResolvedFn::new(b"openat\0");
static REAL_OPEN64: ResolvedFn = ResolvedFn::new(b"open64\0");
static REAL___OPEN64_2: ResolvedFn = ResolvedFn::new(b"__open64_2\0");
static REAL___OPEN_2: ResolvedFn = ResolvedFn::new(b"__open_2\0");
static REAL_OPENAT64: ResolvedFn = ResolvedFn::new(b"openat64\0");
static REAL___OPENAT64_2: ResolvedFn = ResolvedFn::new(b"__openat64_2\0");
static REAL___OPENAT_2: ResolvedFn = ResolvedFn::new(b"__openat_2\0");
static REAL_STAT: ResolvedFn = ResolvedFn::new(b"__xstat\0");
static REAL_ACCESS: ResolvedFn = ResolvedFn::new(b"access\0");
static REAL_FACCESSAT: ResolvedFn = ResolvedFn::new(b"faccessat\0");
static REAL_READLINK: ResolvedFn = ResolvedFn::new(b"readlink\0");
static REAL_READLINKAT: ResolvedFn = ResolvedFn::new(b"readlinkat\0");
static REAL_CLOSE: ResolvedFn = ResolvedFn::new(b"close\0");
static REAL_UNLINK: ResolvedFn = ResolvedFn::new(b"unlink\0");
static REAL_UNLINKAT: ResolvedFn = ResolvedFn::new(b"unlinkat\0");
static REAL_REMOVE: ResolvedFn = ResolvedFn::new(b"remove\0");
static REAL_CHMOD: ResolvedFn = ResolvedFn::new(b"chmod\0");
static REAL_FCHMOD: ResolvedFn = ResolvedFn::new(b"fchmod\0");
static REAL_MKDIR: ResolvedFn = ResolvedFn::new(b"mkdir\0");
static REAL_MKDIRAT: ResolvedFn = ResolvedFn::new(b"mkdirat\0");
static REAL_RMDIR: ResolvedFn = ResolvedFn::new(b"rmdir\0");
static REAL_RENAME: ResolvedFn = ResolvedFn::new(b"rename\0");
static REAL_RENAMEAT: ResolvedFn = ResolvedFn::new(b"renameat\0");
static REAL_SYMLINK: ResolvedFn = ResolvedFn::new(b"symlink\0");
static REAL_SYMLINKAT: ResolvedFn = ResolvedFn::new(b"symlinkat\0");
static REAL_LINK: ResolvedFn = ResolvedFn::new(b"link\0");
static REAL_LINKAT: ResolvedFn = ResolvedFn::new(b"linkat\0");
static REAL_TRUNCATE: ResolvedFn = ResolvedFn::new(b"truncate\0");
static REAL_FOPEN: ResolvedFn = ResolvedFn::new(b"fopen\0");
static REAL_FOPEN64: ResolvedFn = ResolvedFn::new(b"fopen64\0");
static REAL_FDOPEN: ResolvedFn = ResolvedFn::new(b"fdopen\0");
static REAL_FCLOSE: ResolvedFn = ResolvedFn::new(b"fclose\0");

/// Permission bits that make a `chmod` dangerous: setuid, setgid, or
/// world-writable. Assigning any of these from data derived from untrusted
/// input (e.g. an archive extractor honouring an attacker-controlled entry
/// mode) is a CWE-732 incorrect-permission-assignment vulnerability.
fn mode_is_insecure(mode: libc::mode_t) -> bool {
    mode & (libc::S_ISUID | libc::S_ISGID | libc::S_IWOTH) != 0
}

/// A directory mode is insecure if it is world-writable WITHOUT the sticky bit
/// (any local user can then rename/delete entries), or setuid/setgid. A
/// world-writable *sticky* directory (mode `01777`, the `/tmp` pattern) is the
/// safe idiom and is not flagged.
fn dir_mode_is_insecure(mode: libc::mode_t) -> bool {
    (mode & libc::S_IWOTH != 0 && mode & libc::S_ISVTX == 0)
        || mode & (libc::S_ISUID | libc::S_ISGID) != 0
}

/// The permission bits of the directory `mkdir`/`mkdirat` just created at
/// `path` (relative to `dirfd`): the mode it asked for less the umask. The
/// usual `mkdir(path, 0777)` creates a `0755` directory under umask 022, so
/// the requested mode says nothing about what was assigned. A raw
/// `newfstatat`, as the shim hooks `stat`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn created_dir_mode(dirfd: libc::c_int, path: *const libc::c_char) -> Option<libc::mode_t> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `path` is the NUL-terminated path the hook was called with and
    // `stat` is a writable `struct stat`, the layout the kernel's newfstatat
    // fills on these architectures.
    let result = unsafe {
        libc::syscall(
            libc::SYS_newfstatat,
            dirfd,
            path,
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return None;
    }
    // SAFETY: the syscall succeeded and filled `stat`.
    Some(unsafe { stat.assume_init() }.st_mode & 0o7777)
}

/// Elsewhere the shim cannot read back what was created; the requested mode
/// is all it has.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn created_dir_mode(_dirfd: libc::c_int, _path: *const libc::c_char) -> Option<libc::mode_t> {
    None
}

/// Whether a `mkdir` that returned `result` assigned insecure permissions:
/// only a directory it created counts, by the mode it was created with.
fn created_dir_is_insecure(
    result: libc::c_int,
    dirfd: libc::c_int,
    path: *const libc::c_char,
    requested: libc::mode_t,
) -> Option<libc::mode_t> {
    if result != 0 {
        return None;
    }
    let mode = created_dir_mode(dirfd, path).unwrap_or(requested);
    dir_mode_is_insecure(mode).then_some(mode)
}

/// World-writable directories where a predictably-named file is exposed to a
/// symlink / temp-file race by any other local user.
fn in_world_writable_tmp(path: &[u8]) -> bool {
    const DIRS: &[&[u8]] = &[b"/tmp/", b"/var/tmp/", b"/dev/shm/"];
    DIRS.iter().any(|dir| path.starts_with(dir))
}

/// A file *created* in a world-writable temp directory with O_CREAT but
/// without O_EXCL: the classic insecure-temporary-file pattern (CWE-377). The
/// missing O_EXCL means an attacker who pre-creates a symlink at the
/// predictable path can redirect the write. O_TMPFILE creations are anonymous
/// (no name) and never set O_CREAT, so they are excluded automatically.
fn tempfile_is_insecure(path: &[u8], flags: libc::c_int) -> bool {
    flags & libc::O_CREAT != 0
        && flags & libc::O_EXCL == 0
        && crate::reentrancy::own_work(|| in_world_writable_tmp(path))
}

/// Record an attempt to create an insecure temporary file. The attempt itself
/// is the signal (the race exists whether or not this particular open won),
/// so this logs on the requested flags regardless of the call's result.
fn log_insecure_tempfile(api: &[u8], path: &[u8], flags: libc::c_int) {
    // BHF's own infrastructure files (the coverage/value-profile/cmplog
    // SHM, event logs, runtrace log) are created by the harness driver itself,
    // not the target, and legitimately use O_CREAT-without-O_EXCL in the work
    // dir. Flagging them is a false positive (#403), so apply the same
    // audit-path filter the other fs loggers use — it excludes the engine-owned
    // harness dir wherever `--work-dir` points, not just the default name.
    if !should_audit_path(path) {
        return;
    }
    let mut b = Builder::new(b"insecure_tempfile");
    b.field_api(api);
    b.field_str(b"p", path);
    b.field_i64(b"f", flags as i64);
    b.emit();
}

/// Record a successful path existence/permission check (the "time of check"
/// half of a TOCTOU pair, CWE-367). The cli correlates this with a later open
/// of the same path; keeping the correlation in the cli rather than the shim
/// avoids any signal-unsafe cross-call state here.
fn log_path_check(api: &[u8], path: &[u8]) {
    if !should_audit_path(path) {
        return;
    }
    let mut b = Builder::new(b"path_check");
    b.field_api(api);
    b.field_str(b"p", path);
    b.emit();
}

/// Preserve errno across our logging path. We may call write(2) in
/// emit() which can clobber errno.
fn save_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

fn restore_errno(saved: i32) {
    unsafe { *libc::__errno_location() = saved };
}

unsafe fn path_bytes_from_ptr(p: *const libc::c_char) -> &'static [u8] {
    if p.is_null() {
        return &[];
    }
    let cstr = CStr::from_ptr(p);
    // Cast to 'static — we're only ever using the bytes inside the
    // current call and never escape them past the hook return.
    let slice: &[u8] = cstr.to_bytes();
    std::mem::transmute::<&[u8], &'static [u8]>(slice)
}

/// Minimum run of fuzz-input-derived bytes a path must contain before it
/// is treated as taint (#422). Short runs match almost any input by
/// chance; 4 bytes is the floor the shim uses for byte-origin taint.
const TAINT_MIN_LEN: usize = 4;

/// Append byte-origin taint fields to a path event when the path was
/// derived from the current fuzz input: `u`=1 (controlled) and `o`=the
/// input offset where the path bytes originate. Mirrors the printf
/// format-string hook's `u` flag so the CLI can confirm a
/// path-controlled-open candidate (BHF-405) with a source→sink path.
fn append_path_taint(b: &mut Builder, path: &[u8]) {
    b.field_taint(|| {
        crate::fakes::input_file::refresh_from_disk();
        crate::fakes::fuzz_input::taint_span(path, TAINT_MIN_LEN)
    });
}

fn log_path_miss(event: &[u8], path: &[u8], result: i64, errno: i32) {
    if !should_audit_path(path) {
        return;
    }
    let mut b = Builder::new(event);
    b.field_str(b"p", path);
    b.field_i64(b"r", result);
    b.field_i64(b"n", errno as i64);
    append_path_taint(&mut b, path);
    b.emit();
}

/// The descriptors whose open went to the log and whose close did not yet.
static LOGGED_OPEN: FdSet = FdSet::new();

fn log_path_open(event: &[u8], path: &[u8], fd: libc::c_int) {
    if fd < 0 || !should_audit_path(path) {
        return;
    }
    LOGGED_OPEN.insert(fd);
    let mut b = Builder::new(event);
    b.field_str(b"p", path);
    b.field_i64(b"d", fd as i64);
    b.field_i64(b"r", fd as i64);
    append_path_taint(&mut b, path);
    b.emit();
}

/// What has to happen while `fd` still has its number. As soon as the real
/// close is done, another thread's `open` can get the same one: in the log it
/// comes after this close, and if it is a fake device's, the mark it sets
/// stays. A close is logged only where it ends an open that was. Keeps
/// `errno`.
unsafe fn before_close(fd: libc::c_int) {
    crate::fakes::memfd::clear_fake_fd(fd);
    let Some(_g) = HookGuard::acquire() else {
        return;
    };
    let saved_errno = save_errno();
    let is_open = || libc::fcntl(fd, libc::F_GETFD) >= 0;
    if LOGGED_OPEN.remove(fd).unwrap_or_else(is_open) {
        let mut b = Builder::new(b"close");
        b.field_i64(b"d", fd as i64);
        b.field_i64(b"r", 0);
        b.emit();
    }
    restore_errno(saved_errno);
}

fn log_path_delete(event: &[u8], path: &[u8], result: libc::c_int) {
    if result != 0 || !should_audit_path(path) {
        return;
    }
    let mut b = Builder::new(event);
    b.field_str(b"p", path);
    b.field_i64(b"r", result as i64);
    b.emit();
}

/// Emit a `fs_destroy` sink event for a path reaching a destructive filesystem
/// API during a fuzz execution, tagged with byte-origin taint (#422) when a
/// contiguous run of the path came from the current fuzz input. Emitted on every
/// call (regardless of result, so an ENOENT attempt on a controlled path still
/// registers) so the CLI's destructive-path sink oracle (BHF-440) can confirm a
/// fuzz-controlled path and suppress a constant one. Caller holds a HookGuard.
fn emit_fs_destroy(api: &[u8], path: &[u8]) {
    if path.is_empty() || !should_audit_path(path) {
        return;
    }
    let mut b = Builder::new(b"fs_destroy");
    b.field_api(api);
    b.field_str(b"p", path);
    b.field_taint(|| crate::fakes::fuzz_input::input_derived_run(path, TAINT_MIN_LEN));
    b.emit();
}

/// Record an attempt to set dangerous (setuid/setgid/world-writable) permissions.
/// The attempt itself is the security signal, so this logs on the requested mode
/// regardless of the call's result.
fn log_insecure_chmod(path: &[u8], mode: libc::mode_t) {
    let mut b = Builder::new(b"insecure_chmod");
    b.field_str(b"p", path);
    b.field_i64(b"m", mode as i64);
    b.emit();
}

/// Memory-mapped device files a driver `open`s and then `mmap`s to reach device
/// registers (#441). Matched by exact name or `/dev/` family prefix, as the
/// shim's own work: `open` asks before any hook guard is held, and these
/// names must never reach the comparison log as the target's.
fn is_mmio_device_path(path: &[u8]) -> bool {
    let _own = crate::reentrancy::OwnWork::enter();
    const EXACT: &[&[u8]] = &[b"/dev/mem", b"/dev/kmem", b"/dev/gpiomem", b"/dev/watchdog"];
    if EXACT.contains(&path) {
        return true;
    }
    const PREFIX: &[&[u8]] = &[
        b"/dev/uio",      // userspace I/O (uio0, uio1, ...)
        b"/dev/mtd",      // raw flash (mtd0, mtd0ro, ...)
        b"/dev/i2c-",     // I2C buses
        b"/dev/spidev",   // SPI devices
        b"/dev/watchdog", // watchdog0, ...
    ];
    PREFIX.iter().any(|p| path.starts_with(p))
}

fn log_mmio(path: &[u8], fd: libc::c_int) {
    // Unlike log_path_open, this is NOT gated on should_audit_path (which excludes
    // /dev/): MMIO devices live under /dev/ and are exactly what we substitute.
    if let Some(_g) = HookGuard::acquire() {
        let mut b = Builder::new(b"mmio");
        b.field_str(b"p", path);
        b.field_i64(b"d", fd as i64);
        b.field_i64(b"v", 1);
        b.emit();
    }
}

/// #441: during a fuzz pass, an `open` of a memory-mapped device is redirected to
/// a private, mode-filled memfd so the driver's subsequent `mmap` + register
/// reads hit fuzz-controlled memory instead of real hardware (and the
/// unprivileged open that would fail with EACCES now succeeds). Returns the fake
/// fd to hand back, or `None` to keep the real result. Any real fd that opened is
/// closed so the fuzzer never maps real device memory.
unsafe fn maybe_substitute_mmio(path: &[u8], real_result: libc::c_int) -> Option<libc::c_int> {
    if !crate::fakes::mode::current().is_faking() || !is_mmio_device_path(path) {
        return None;
    }
    if real_result >= 0 {
        libc::close(real_result);
    }
    let fake = crate::fakes::memfd::create_fake_mmio_fd(path);
    if fake < 0 {
        return None;
    }
    log_mmio(path, fake);
    Some(fake)
}

#[no_mangle]
pub unsafe extern "C" fn open(
    path: *const libc::c_char,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    let real = REAL_OPEN.ptr() as *const ();
    if real.is_null() {
        // dlsym failed; fall back to libc directly (which is the
        // same call but routed via libc's own indirect ptr).
        return libc::open(path, flags, mode);
    }
    let real: OpenFn = std::mem::transmute(real);
    let result = real(path, flags, mode);
    after_open(b"open", path, flags, result)
}

type OpenFn = unsafe extern "C" fn(*const libc::c_char, libc::c_int, libc::mode_t) -> libc::c_int;
type Open2Fn = unsafe extern "C" fn(*const libc::c_char, libc::c_int) -> libc::c_int;
type OpenatFn = unsafe extern "C" fn(
    libc::c_int,
    *const libc::c_char,
    libc::c_int,
    libc::mode_t,
) -> libc::c_int;
type Openat2Fn = unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::c_int) -> libc::c_int;

/// `open64`, and the fortified `__open64_2` / `__open_2`: what a program
/// built with 64-bit file offsets or `_FORTIFY_SOURCE` calls, as
/// distribution interpreters (CPython, Perl) are. They were not hooked, so
/// every file such a process opened went unseen (#300). Logged as `open`.
#[no_mangle]
pub unsafe extern "C" fn open64(
    path: *const libc::c_char,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    let real = REAL_OPEN64.ptr() as *const ();
    if real.is_null() {
        return libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path, flags, mode) as libc::c_int;
    }
    let real: OpenFn = std::mem::transmute(real);
    let result = real(path, flags, mode);
    after_open(b"open", path, flags, result)
}

#[no_mangle]
pub unsafe extern "C" fn __open64_2(path: *const libc::c_char, flags: libc::c_int) -> libc::c_int {
    open_2(&REAL___OPEN64_2, path, flags)
}

#[no_mangle]
pub unsafe extern "C" fn __open_2(path: *const libc::c_char, flags: libc::c_int) -> libc::c_int {
    open_2(&REAL___OPEN_2, path, flags)
}

unsafe fn open_2(real: &ResolvedFn, path: *const libc::c_char, flags: libc::c_int) -> libc::c_int {
    let real = real.ptr() as *const ();
    if real.is_null() {
        return libc::syscall(libc::SYS_openat, libc::AT_FDCWD, path, flags, 0) as libc::c_int;
    }
    let real: Open2Fn = std::mem::transmute(real);
    let result = real(path, flags);
    after_open(b"open", path, flags, result)
}

/// The work every open hook does with the real call's `result`: substitute
/// a faked MMIO device, log an insecure temporary file, the open, or the
/// missing file (and fake it when faking), under `api`.
unsafe fn after_open(
    api: &'static [u8],
    path: *const libc::c_char,
    flags: libc::c_int,
    result: libc::c_int,
) -> libc::c_int {
    let saved_errno = save_errno();
    // Everything from here on is the shim's own work: the path is classified
    // before any hook guard is held, and those comparisons are not the target's.
    let _own = crate::reentrancy::OwnWork::enter();
    let path_bytes = path_bytes_from_ptr(path);
    crate::gate::note_open(path_bytes);
    if crate::gate::is_bhf_file(path_bytes) {
        restore_errno(saved_errno);
        return result;
    }
    if let Some(fake) = maybe_substitute_mmio(path_bytes, result) {
        restore_errno(saved_errno);
        return fake;
    }
    if tempfile_is_insecure(path_bytes, flags) {
        if let Some(_g) = HookGuard::acquire() {
            log_insecure_tempfile(api, path_bytes, flags);
        }
    }
    if result >= 0 {
        if let Some(_g) = HookGuard::acquire() {
            log_path_open(api, path_bytes, result);
        }
    } else if saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            log_path_miss(api, path_bytes, result as i64, saved_errno);
        }
        if crate::fakes::mode::current().is_faking() && should_audit_path(path_bytes) {
            let fake_fd = crate::fakes::memfd::create_fake_file_fd(path_bytes);
            if fake_fd >= 0 {
                if let Some(_g) = HookGuard::acquire() {
                    log_path_open(api, path_bytes, fake_fd);
                }
                restore_errno(saved_errno);
                return fake_fd;
            }
        }
    }
    restore_errno(saved_errno);
    result
}

type FopenFn = unsafe extern "C" fn(*const libc::c_char, *const libc::c_char) -> *mut libc::FILE;

/// `fopen` / `fopen64`: glibc opens the file through an internal call that
/// never reaches the `open` hook, so these are hooked themselves and log the
/// same open / missing-file events under their own names. A sanitizer runtime
/// that defines `fopen` in the executable forwards to the next definition,
/// which is this one. A missing file is reported, not faked.
unsafe fn fopen_hooked(
    real: &ResolvedFn,
    api: &'static [u8],
    path: *const libc::c_char,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    let real = real.ptr() as *const ();
    if real.is_null() {
        // Calling libc's `fopen` here would bind back to this hook.
        *libc::__errno_location() = libc::ENOSYS;
        return std::ptr::null_mut();
    }
    let real: FopenFn = std::mem::transmute(real);
    let file = real(path, mode);
    let saved_errno = save_errno();
    let path_bytes = path_bytes_from_ptr(path);
    // A Lua driver marks target entry with io.open, which is fopen (#301).
    crate::gate::note_open(path_bytes);
    if crate::gate::is_bhf_file(path_bytes) {
        restore_errno(saved_errno);
        return file;
    }
    if let Some(_g) = HookGuard::acquire() {
        if !file.is_null() {
            log_path_open(api, path_bytes, libc::fileno(file));
        } else if saved_errno == libc::ENOENT {
            log_path_miss(api, path_bytes, -1, saved_errno);
        }
    }
    restore_errno(saved_errno);
    file
}

#[no_mangle]
pub unsafe extern "C" fn fopen(
    path: *const libc::c_char,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    fopen_hook(path, mode)
}

#[no_mangle]
pub unsafe extern "C" fn fopen64(
    path: *const libc::c_char,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    fopen64_hook(path, mode)
}

/// The `fopen` hook under a name nothing else defines. The address of the
/// exported `fopen` is preemptible: taken here it resolves to the first
/// `fopen` in the process, which in a sanitized program is the sanitizer's
/// own interceptor. `dlsym(RTLD_NEXT, "fopen")` hands out this one. Never
/// inlined into the exported `fopen`: two identical bodies would be merged
/// into one symbol in an optimized build, and this address would become the
/// preemptible one again.
#[inline(never)]
pub(crate) unsafe extern "C" fn fopen_hook(
    path: *const libc::c_char,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    fopen_hooked(&REAL_FOPEN, b"fopen", path, mode)
}

/// [`fopen_hook`] for `fopen64`.
#[inline(never)]
pub(crate) unsafe extern "C" fn fopen64_hook(
    path: *const libc::c_char,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    fopen_hooked(&REAL_FOPEN64, b"fopen64", path, mode)
}

type FdopenFn = unsafe extern "C" fn(libc::c_int, *const libc::c_char) -> *mut libc::FILE;
type FcloseFn = unsafe extern "C" fn(*mut libc::FILE) -> libc::c_int;

/// `fdopen`: wraps a descriptor the target already opened (and the `open`
/// hook already logged) in a stream. Logged as an `fdopen` event naming the
/// descriptor, so the `fclose` that ends the stream is seen to close it.
#[no_mangle]
pub unsafe extern "C" fn fdopen(fd: libc::c_int, mode: *const libc::c_char) -> *mut libc::FILE {
    fdopen_hook(fd, mode)
}

/// The `fdopen` hook `dlsym(RTLD_NEXT, "fdopen")` hands out; see
/// [`fopen_hook`] for why it has a name of its own.
#[inline(never)]
pub(crate) unsafe extern "C" fn fdopen_hook(
    fd: libc::c_int,
    mode: *const libc::c_char,
) -> *mut libc::FILE {
    let real = REAL_FDOPEN.ptr() as *const ();
    if real.is_null() {
        // Calling libc's `fdopen` here would bind back to this hook.
        *libc::__errno_location() = libc::ENOSYS;
        return std::ptr::null_mut();
    }
    let real: FdopenFn = std::mem::transmute(real);
    let file = real(fd, mode);
    let saved_errno = save_errno();
    if !file.is_null() && fd >= 0 {
        if let Some(_g) = HookGuard::acquire() {
            let mut b = Builder::new(b"fdopen");
            b.field_i64(b"d", fd as i64);
            b.field_str(b"m", path_bytes_from_ptr(mode));
            b.emit();
        }
    }
    restore_errno(saved_errno);
    file
}

/// `fclose`: glibc closes the stream's descriptor internally, never through
/// the `close` hook, so without this every `fopen`ed file would read as
/// leaked. It is logged as a `close`, which `fclose` does even when flushing
/// fails.
#[no_mangle]
pub unsafe extern "C" fn fclose(file: *mut libc::FILE) -> libc::c_int {
    fclose_hook(file)
}

/// The `fclose` hook `dlsym(RTLD_NEXT, "fclose")` hands out, so a
/// sanitizer's `fclose` interceptor in the executable reaches it; see
/// [`fopen_hook`] for why it has a name of its own.
#[inline(never)]
pub(crate) unsafe extern "C" fn fclose_hook(file: *mut libc::FILE) -> libc::c_int {
    let real = REAL_FCLOSE.ptr() as *const ();
    if real.is_null() {
        // Calling libc's `fclose` here would bind back to this hook.
        *libc::__errno_location() = libc::ENOSYS;
        return libc::EOF;
    }
    let real: FcloseFn = std::mem::transmute(real);
    let saved_errno = save_errno();
    let fd = if file.is_null() {
        -1
    } else {
        libc::fileno(file)
    };
    restore_errno(saved_errno);
    before_close(fd);
    let result = real(file);
    let saved_errno = save_errno();
    if fd >= 0 && (result == 0 || saved_errno != libc::EBADF) {
        crate::hooks::net::desocket_closed(fd);
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn openat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    openat_hooked(&REAL_OPENAT, dirfd, path, flags, mode)
}

/// `openat64`, and the fortified `__openat64_2` / `__openat_2` (see
/// [`open64`]). Logged as `openat`.
#[no_mangle]
pub unsafe extern "C" fn openat64(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    openat_hooked(&REAL_OPENAT64, dirfd, path, flags, mode)
}

#[no_mangle]
pub unsafe extern "C" fn __openat64_2(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
) -> libc::c_int {
    openat_2(&REAL___OPENAT64_2, dirfd, path, flags)
}

#[no_mangle]
pub unsafe extern "C" fn __openat_2(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
) -> libc::c_int {
    openat_2(&REAL___OPENAT_2, dirfd, path, flags)
}

unsafe fn openat_hooked(
    real: &ResolvedFn,
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> libc::c_int {
    let real = real.ptr() as *const ();
    if real.is_null() {
        // Defense in depth: never call the exported `openat` symbol
        // here — it would re-enter this hook and recurse forever. Go
        // straight to the kernel.
        return libc::syscall(libc::SYS_openat, dirfd, path, flags, mode) as libc::c_int;
    }
    let real: OpenatFn = std::mem::transmute(real);
    let result = real(dirfd, path, flags, mode);
    after_open(b"openat", path, flags, result)
}

unsafe fn openat_2(
    real: &ResolvedFn,
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
) -> libc::c_int {
    let real = real.ptr() as *const ();
    if real.is_null() {
        return libc::syscall(libc::SYS_openat, dirfd, path, flags, 0) as libc::c_int;
    }
    let real: Openat2Fn = std::mem::transmute(real);
    let result = real(dirfd, path, flags);
    after_open(b"openat", path, flags, result)
}

#[no_mangle]
pub unsafe extern "C" fn access(path: *const libc::c_char, mode: libc::c_int) -> libc::c_int {
    let real = REAL_ACCESS.ptr() as *const ();
    if real.is_null() {
        return libc::access(path, mode);
    }
    let real: unsafe extern "C" fn(*const libc::c_char, libc::c_int) -> libc::c_int =
        std::mem::transmute(real);
    let result = real(path, mode);
    let saved_errno = save_errno();
    if result == 0 {
        if let Some(_g) = HookGuard::acquire() {
            log_path_check(b"access", path_bytes_from_ptr(path));
        }
    } else if saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            let path_bytes = path_bytes_from_ptr(path);
            log_path_miss(b"access", path_bytes, result as i64, saved_errno);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn faccessat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    mode: libc::c_int,
    flags: libc::c_int,
) -> libc::c_int {
    let real = REAL_FACCESSAT.ptr() as *const ();
    if real.is_null() {
        // Raw-syscall fallback (never re-enter the exported hook). The
        // bare faccessat syscall takes no flags; flags need faccessat2.
        return if flags == 0 {
            libc::syscall(libc::SYS_faccessat, dirfd, path, mode) as libc::c_int
        } else {
            libc::syscall(libc::SYS_faccessat2, dirfd, path, mode, flags) as libc::c_int
        };
    }
    let real: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        libc::c_int,
        libc::c_int,
    ) -> libc::c_int = std::mem::transmute(real);
    let result = real(dirfd, path, mode, flags);
    let saved_errno = save_errno();
    if result == 0 {
        if let Some(_g) = HookGuard::acquire() {
            log_path_check(b"faccessat", path_bytes_from_ptr(path));
        }
    } else if saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            let path_bytes = path_bytes_from_ptr(path);
            log_path_miss(b"faccessat", path_bytes, result as i64, saved_errno);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn readlink(
    path: *const libc::c_char,
    buf: *mut libc::c_char,
    bufsiz: libc::size_t,
) -> libc::ssize_t {
    let real = REAL_READLINK.ptr() as *const ();
    if real.is_null() {
        return libc::readlink(path, buf, bufsiz);
    }
    let real: unsafe extern "C" fn(
        *const libc::c_char,
        *mut libc::c_char,
        libc::size_t,
    ) -> libc::ssize_t = std::mem::transmute(real);
    let result = real(path, buf, bufsiz);
    let saved_errno = save_errno();
    if result < 0 && saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            let path_bytes = path_bytes_from_ptr(path);
            log_path_miss(b"readlink", path_bytes, result as i64, saved_errno);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn readlinkat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    buf: *mut libc::c_char,
    bufsiz: libc::size_t,
) -> libc::ssize_t {
    let real = REAL_READLINKAT.ptr() as *const ();
    if real.is_null() {
        // Raw-syscall fallback (never re-enter the exported hook).
        return libc::syscall(libc::SYS_readlinkat, dirfd, path, buf, bufsiz) as libc::ssize_t;
    }
    let real: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        *mut libc::c_char,
        libc::size_t,
    ) -> libc::ssize_t = std::mem::transmute(real);
    let result = real(dirfd, path, buf, bufsiz);
    let saved_errno = save_errno();
    if result < 0 && saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            let path_bytes = path_bytes_from_ptr(path);
            log_path_miss(b"readlinkat", path_bytes, result as i64, saved_errno);
        }
    }
    restore_errno(saved_errno);
    result
}

/// LEGACY: glibc <2.33 routed stat()/lstat() through __xstat;
/// glibc 2.33+ compiles them to direct fstatat(AT_FDCWD, ...) syscalls,
/// bypassing this hook entirely. The hook is preserved for compatibility
/// with older glibc but on most modern hosts it never fires. Slice C
/// adds a fstatat hook to close the gap; for Slice B, openat() and
/// access() catch the common "open a config file" case which is what
/// the audit was primarily after.
#[no_mangle]
pub unsafe extern "C" fn __xstat(
    ver: libc::c_int,
    path: *const libc::c_char,
    buf: *mut libc::stat,
) -> libc::c_int {
    let real = REAL_STAT.ptr() as *const ();
    if real.is_null() {
        // Fall back: glibc only exposes __xstat as an extern, not
        // libc::stat directly. If dlsym failed there's nothing we
        // can do; return -1/ENOENT to keep the contract.
        unsafe { *libc::__errno_location() = libc::ENOENT };
        return -1;
    }
    let real: unsafe extern "C" fn(
        libc::c_int,
        *const libc::c_char,
        *mut libc::stat,
    ) -> libc::c_int = std::mem::transmute(real);
    let result = real(ver, path, buf);
    let saved_errno = save_errno();
    if result < 0 && saved_errno == libc::ENOENT {
        if let Some(_g) = HookGuard::acquire() {
            let path_bytes = path_bytes_from_ptr(path);
            log_path_miss(b"stat", path_bytes, result as i64, saved_errno);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn close(fd: libc::c_int) -> libc::c_int {
    before_close(fd);
    let real = REAL_CLOSE.ptr() as *const ();
    let result = if real.is_null() {
        libc::syscall(libc::SYS_close, fd) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(libc::c_int) -> libc::c_int = std::mem::transmute(real);
        real(fd)
    };
    let saved_errno = save_errno();
    if result == 0 {
        crate::hooks::net::desocket_closed(fd);
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn unlink(path: *const libc::c_char) -> libc::c_int {
    let real = REAL_UNLINK.ptr() as *const ();
    let result = if real.is_null() {
        // aarch64-linux has no legacy unlink syscall number; the unlinkat
        // form is defined on every dist architecture.
        libc::syscall(libc::SYS_unlinkat, libc::AT_FDCWD, path, 0) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(path)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        let path_bytes = path_bytes_from_ptr(path);
        emit_fs_destroy(b"unlink", path_bytes);
        if result == 0 {
            log_path_delete(b"unlink", path_bytes, result);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn unlinkat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    flags: libc::c_int,
) -> libc::c_int {
    let real = REAL_UNLINKAT.ptr() as *const ();
    let result = if real.is_null() {
        libc::syscall(libc::SYS_unlinkat, dirfd, path, flags) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_char,
            libc::c_int,
        ) -> libc::c_int = std::mem::transmute(real);
        real(dirfd, path, flags)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        let path_bytes = path_bytes_from_ptr(path);
        emit_fs_destroy(b"unlinkat", path_bytes);
        if result == 0 {
            log_path_delete(b"unlinkat", path_bytes, result);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn remove(path: *const libc::c_char) -> libc::c_int {
    let real = REAL_REMOVE.ptr() as *const ();
    let result = if real.is_null() {
        libc::remove(path)
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(path)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        let path_bytes = path_bytes_from_ptr(path);
        emit_fs_destroy(b"remove", path_bytes);
        if result == 0 {
            log_path_delete(b"remove", path_bytes, result);
        }
    }
    restore_errno(saved_errno);
    result
}

/// Forward a single-path destructive op (`rmdir`/`truncate`) to the real libc
/// function, auditing the controlled path (BHF-440) before returning. If the real
/// symbol can't be resolved (essentially never for a standard libc function) the
/// call fails with ENOSYS — there is deliberately NO legacy raw-syscall fallback,
/// because the legacy non-`*at` syscall numbers do not exist on every dist
/// architecture (aarch64 dropped them in favour of the `*at` forms).
unsafe fn destructive_one(
    real_fn: &ResolvedFn,
    api: &[u8],
    path: *const libc::c_char,
    call: impl FnOnce(*const ()) -> libc::c_int,
) -> libc::c_int {
    let real = real_fn.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        call(real)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        emit_fs_destroy(api, path_bytes_from_ptr(path));
    }
    restore_errno(saved_errno);
    result
}

/// Audit BOTH controlled paths of a two-path destructive op
/// (`rename`/`link`/`symlink`): a controlled source picks what to move/link, a
/// controlled destination picks what to clobber (BHF-440). The caller has already
/// forwarded to the real function.
unsafe fn audit_destructive_two(
    api: &[u8],
    p1: *const libc::c_char,
    p2: *const libc::c_char,
    result: libc::c_int,
) -> libc::c_int {
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        emit_fs_destroy(api, path_bytes_from_ptr(p1));
        emit_fs_destroy(api, path_bytes_from_ptr(p2));
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn rmdir(path: *const libc::c_char) -> libc::c_int {
    destructive_one(&REAL_RMDIR, b"rmdir", path, |real| {
        let real: unsafe extern "C" fn(*const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(path)
    })
}

#[no_mangle]
pub unsafe extern "C" fn truncate(path: *const libc::c_char, length: libc::off_t) -> libc::c_int {
    destructive_one(&REAL_TRUNCATE, b"truncate", path, |real| {
        let real: unsafe extern "C" fn(*const libc::c_char, libc::off_t) -> libc::c_int =
            std::mem::transmute(real);
        real(path, length)
    })
}

#[no_mangle]
pub unsafe extern "C" fn rename(
    oldpath: *const libc::c_char,
    newpath: *const libc::c_char,
) -> libc::c_int {
    let real = REAL_RENAME.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char, *const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(oldpath, newpath)
    };
    audit_destructive_two(b"rename", oldpath, newpath, result)
}

#[no_mangle]
pub unsafe extern "C" fn renameat(
    oldfd: libc::c_int,
    oldpath: *const libc::c_char,
    newfd: libc::c_int,
    newpath: *const libc::c_char,
) -> libc::c_int {
    let real = REAL_RENAMEAT.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_char,
            libc::c_int,
            *const libc::c_char,
        ) -> libc::c_int = std::mem::transmute(real);
        real(oldfd, oldpath, newfd, newpath)
    };
    audit_destructive_two(b"renameat", oldpath, newpath, result)
}

#[no_mangle]
pub unsafe extern "C" fn symlink(
    target: *const libc::c_char,
    linkpath: *const libc::c_char,
) -> libc::c_int {
    let real = REAL_SYMLINK.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char, *const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(target, linkpath)
    };
    audit_destructive_two(b"symlink", target, linkpath, result)
}

#[no_mangle]
pub unsafe extern "C" fn symlinkat(
    target: *const libc::c_char,
    newdirfd: libc::c_int,
    linkpath: *const libc::c_char,
) -> libc::c_int {
    let real = REAL_SYMLINKAT.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(
            *const libc::c_char,
            libc::c_int,
            *const libc::c_char,
        ) -> libc::c_int = std::mem::transmute(real);
        real(target, newdirfd, linkpath)
    };
    audit_destructive_two(b"symlinkat", target, linkpath, result)
}

#[no_mangle]
pub unsafe extern "C" fn link(
    oldpath: *const libc::c_char,
    newpath: *const libc::c_char,
) -> libc::c_int {
    let real = REAL_LINK.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char, *const libc::c_char) -> libc::c_int =
            std::mem::transmute(real);
        real(oldpath, newpath)
    };
    audit_destructive_two(b"link", oldpath, newpath, result)
}

#[no_mangle]
pub unsafe extern "C" fn linkat(
    oldfd: libc::c_int,
    oldpath: *const libc::c_char,
    newfd: libc::c_int,
    newpath: *const libc::c_char,
    flags: libc::c_int,
) -> libc::c_int {
    let real = REAL_LINKAT.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_char,
            libc::c_int,
            *const libc::c_char,
            libc::c_int,
        ) -> libc::c_int = std::mem::transmute(real);
        real(oldfd, oldpath, newfd, newpath, flags)
    };
    audit_destructive_two(b"linkat", oldpath, newpath, result)
}

pub struct Fs;

impl crate::sdk::FakeResource for Fs {
    fn name(&self) -> &'static str {
        "fs"
    }
    fn intercepts(&self) -> &'static [&'static [u8]] {
        &[
            b"open\0",
            b"openat\0",
            b"close\0",
            // `__xstat` is the only stat-family symbol this module defines, and
            // it is legacy: glibc 2.33+ compiles stat()/lstat() to direct
            // fstatat syscalls that bypass it (see the note above the hook).
            // A bare `stat` was once advertised by `--list-fakes`, overstating
            // what the shim actually sees.
            b"__xstat\0",
            b"fopen\0",
            b"fopen64\0",
            b"fdopen\0",
            b"fclose\0",
            b"unlink\0",
            b"unlinkat\0",
            b"remove\0",
            b"mkdir\0",
            b"mkdirat\0",
            b"rmdir\0",
            b"rename\0",
            b"renameat\0",
            b"symlink\0",
            b"symlinkat\0",
            b"link\0",
            b"linkat\0",
            b"truncate\0",
        ]
    }
    fn is_enabled(&self) -> bool {
        true
    }
    fn describe(&self) -> &'static str {
        "log missing-file ENOENT, fd lifecycle, controlled destructive path ops, and substitute fake file fds"
    }
}

#[no_mangle]
pub unsafe extern "C" fn chmod(path: *const libc::c_char, mode: libc::mode_t) -> libc::c_int {
    let real = REAL_CHMOD.ptr() as *const ();
    let result = if real.is_null() {
        libc::syscall(
            libc::SYS_fchmodat,
            libc::AT_FDCWD,
            path,
            mode as libc::c_uint,
            0,
        ) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char, libc::mode_t) -> libc::c_int =
            std::mem::transmute(real);
        real(path, mode)
    };
    let saved_errno = save_errno();
    if mode_is_insecure(mode) {
        if let Some(_g) = HookGuard::acquire() {
            log_insecure_chmod(path_bytes_from_ptr(path), mode);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn fchmod(fd: libc::c_int, mode: libc::mode_t) -> libc::c_int {
    let real = REAL_FCHMOD.ptr() as *const ();
    let result = if real.is_null() {
        *libc::__errno_location() = libc::ENOSYS;
        -1
    } else {
        let real: unsafe extern "C" fn(libc::c_int, libc::mode_t) -> libc::c_int =
            std::mem::transmute(real);
        real(fd, mode)
    };
    let saved_errno = save_errno();
    if mode_is_insecure(mode) {
        if let Some(_g) = HookGuard::acquire() {
            // No path for an fd-based chmod; record the fd as the subject.
            let mut b = Builder::new(b"insecure_chmod");
            b.field_i64(b"d", fd as i64);
            b.field_i64(b"m", mode as i64);
            b.emit();
        }
    }
    restore_errno(saved_errno);
    result
}

/// Record an attempt to create a world-writable (non-sticky) or setuid/setgid
/// directory. Like chmod, the requested mode is the security signal, so this
/// logs regardless of the call's result.
fn log_insecure_mkdir(api: &[u8], path: &[u8], mode: libc::mode_t) {
    let mut b = Builder::new(b"insecure_mkdir");
    b.field_api(api);
    b.field_str(b"p", path);
    b.field_i64(b"m", mode as i64);
    b.emit();
}

#[no_mangle]
pub unsafe extern "C" fn mkdir(path: *const libc::c_char, mode: libc::mode_t) -> libc::c_int {
    let real = REAL_MKDIR.ptr() as *const ();
    let result = if real.is_null() {
        libc::syscall(
            libc::SYS_mkdirat,
            libc::AT_FDCWD,
            path,
            mode as libc::c_uint,
        ) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(*const libc::c_char, libc::mode_t) -> libc::c_int =
            std::mem::transmute(real);
        real(path, mode)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        emit_fs_destroy(b"mkdir", path_bytes_from_ptr(path));
        if let Some(created) = created_dir_is_insecure(result, libc::AT_FDCWD, path, mode) {
            log_insecure_mkdir(b"mkdir", path_bytes_from_ptr(path), created);
        }
    }
    restore_errno(saved_errno);
    result
}

#[no_mangle]
pub unsafe extern "C" fn mkdirat(
    dirfd: libc::c_int,
    path: *const libc::c_char,
    mode: libc::mode_t,
) -> libc::c_int {
    let real = REAL_MKDIRAT.ptr() as *const ();
    let result = if real.is_null() {
        libc::syscall(libc::SYS_mkdirat, dirfd, path, mode as libc::c_uint) as libc::c_int
    } else {
        let real: unsafe extern "C" fn(
            libc::c_int,
            *const libc::c_char,
            libc::mode_t,
        ) -> libc::c_int = std::mem::transmute(real);
        real(dirfd, path, mode)
    };
    let saved_errno = save_errno();
    if let Some(_g) = HookGuard::acquire() {
        emit_fs_destroy(b"mkdirat", path_bytes_from_ptr(path));
        if let Some(created) = created_dir_is_insecure(result, dirfd, path, mode) {
            log_insecure_mkdir(b"mkdirat", path_bytes_from_ptr(path), created);
        }
    }
    restore_errno(saved_errno);
    result
}

#[cfg(test)]
mod tests {
    use super::{created_dir_is_insecure, dir_mode_is_insecure, tempfile_is_insecure};

    #[test]
    fn dir_mode_flags_world_writable_without_sticky() {
        // World-writable without the sticky bit is unsafe...
        assert!(dir_mode_is_insecure(0o777));
        assert!(dir_mode_is_insecure(0o0002));
        // ...setuid/setgid dirs are flagged...
        assert!(dir_mode_is_insecure(0o2755));
        // ...but the sticky /tmp idiom and private modes are fine.
        assert!(!dir_mode_is_insecure(0o1777));
        assert!(!dir_mode_is_insecure(0o0755));
    }

    /// A `mkdir` that failed created nothing, whatever mode it asked for.
    #[test]
    fn a_failed_mkdir_assigns_no_permissions() {
        let path = c"/nonexistent-bhf-parent/child";
        assert_eq!(
            created_dir_is_insecure(-1, libc::AT_FDCWD, path.as_ptr(), 0o777),
            None
        );
    }

    #[test]
    fn flags_world_writable_create_without_o_excl() {
        let create = libc::O_WRONLY | libc::O_CREAT;
        assert!(tempfile_is_insecure(b"/tmp/scratch.123", create));
        assert!(tempfile_is_insecure(
            b"/var/tmp/x",
            libc::O_RDWR | libc::O_CREAT
        ));
        assert!(tempfile_is_insecure(b"/dev/shm/y", create));
    }

    #[test]
    fn ignores_o_excl_non_create_and_private_dirs() {
        let create = libc::O_WRONLY | libc::O_CREAT;
        // O_EXCL makes the create safe (no symlink race).
        assert!(!tempfile_is_insecure(b"/tmp/x", create | libc::O_EXCL));
        // Opening an existing temp file for read is not a create.
        assert!(!tempfile_is_insecure(b"/tmp/x", libc::O_RDONLY));
        // A private directory is not world-writable.
        assert!(!tempfile_is_insecure(b"/home/user/.cache/x", create));
        assert!(!tempfile_is_insecure(b"/tmpfoo/x", create)); // not under /tmp/
    }
}
