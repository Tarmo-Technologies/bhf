// SPDX-License-Identifier: Apache-2.0

//! The runtrace log and the events in it. Each event is one JSON line,
//! formatted into a 4 KiB stack buffer and appended with one write(2), the log
//! being opened on first use. No heap allocations: the host process may be
//! inside its own allocator on the path we're called from.
//!
//! The log's path comes from the `BHF_RUNTRACE_LOG` env var. When that var is
//! unset (host is not running under bhf auto), nothing is written. Which
//! events are, of a run that has more than the log can hold, is
//! [`crate::execution_log`]'s to decide.

use std::ffi::CString;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicI32, Ordering};

use crate::event_key::{EventKey, SinkClass};
use crate::execution_log::{self, Wanted};
use crate::{log_size, seen};

/// Sentinel: fd not yet opened. -2 instead of -1 because some
/// system calls genuinely return -1 as a valid (just-failed) fd.
const FD_UNINITIALIZED: i32 = -2;
const FD_DISABLED: i32 = -1;

static LOG_FD: AtomicI32 = AtomicI32::new(FD_UNINITIALIZED);

/// The most bytes of one event.
pub const EVENT_BUFFER_SIZE: usize = 4096;

/// Append whole lines to the runtrace log; nothing without one. One write(2),
/// so that lines of several threads and processes do not mix, unless the
/// kernel takes only a part.
pub fn append(mut lines: &[u8]) {
    let fd = ensure_fd();
    while fd >= 0 && !lines.is_empty() {
        // SAFETY: `lines` is readable for its length.
        let written = unsafe { libc::write(fd, lines.as_ptr().cast(), lines.len()) };
        match usize::try_from(written) {
            Ok(n) if n > 0 => lines = &lines[n..],
            _ => return,
        }
    }
}

/// The size of the runtrace log, which every process writing it adds to:
/// `fstat` of the open log. `None` when no log is open or `fstat` fails.
pub fn log_len() -> Option<u64> {
    let fd = ensure_fd();
    if fd < 0 {
        return None;
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` is the open log and `stat` a writable `struct stat`.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat succeeded and filled `stat`.
    Some(unsafe { stat.assume_init() }.st_size as u64)
}

/// What the line of a comparison begins with, whoever wrote it. bhf looks for
/// the same bytes to leave these lines out.
const COMPARISON: &[u8] = b"{\"e\":\"cmplog\"";

pub fn is_comparison(line: &[u8]) -> bool {
    line.starts_with(COMPARISON)
}

/// Read the log from the offset `at` on: where it ends, and how many bytes of
/// events are in that part. `None` for a log that can only be written.
pub fn events_behind(at: u64) -> Option<(u64, u64)> {
    count_events(ensure_fd(), at)
}

fn count_events(fd: i32, mut at: u64) -> Option<(u64, u64)> {
    // Small, for this may be a hook in a thread with little stack.
    let mut buf = [0u8; 2048];
    let mut events = 0;
    loop {
        // SAFETY: the kernel writes at most the buffer's length into it. A
        // raw call, so that ThreadSanitizer does not take it for something
        // that orders the target's threads.
        let read = unsafe { libc::syscall(libc::SYS_pread64, fd, buf.as_mut_ptr(), buf.len(), at) };
        let read = &buf[..usize::try_from(read).ok()?];
        if read.is_empty() {
            return Some((at, events));
        }
        let mut line_start = 0;
        for newline in memchr::memchr_iter(b'\n', read) {
            let line = &read[line_start..=newline];
            line_start += line.len();
            if !is_comparison(line) {
                events += line.len() as u64;
            }
        }
        if line_start == 0 {
            // A part of a long line, which is no comparison.
            line_start = read.len();
            events += line_start as u64;
        }
        at += line_start as u64;
    }
}

/// The event of the line the shim starts its writes to a runtrace log with.
pub const SHIM_LOADED_EVENT: &str = "shim_loaded";

/// The whole marker line, `SHIM_LOADED_EVENT` as a runtrace event.
const SHIM_LOADED_LINE: &[u8] = b"{\"e\":\"shim_loaded\"}\n";

/// How far into the log the shim looks for a marker an earlier process wrote.
/// bhf looks for it as far, so a marker the shim finds there is one bhf finds.
const MARKER_SCAN_BYTES: usize = 64 * 1024;

/// Open the runtrace log as soon as the shim is loaded, so a run whose target
/// touches nothing the shim records still gets the load marker that
/// [`ensure_fd`] writes. bhf removes the log before a run and reads that line
/// afterwards as proof that the shim was preloaded; a harness the dynamic
/// loader did not preload the shim into (a path `LD_PRELOAD` splits, a library
/// it refuses to load) leaves none. The log's existence proves nothing: the
/// fuzz driver opens the same path for its comparison records whether or not
/// the shim is loaded.
#[used]
#[link_section = ".init_array"]
static OPEN_LOG_AT_LOAD: extern "C" fn() = open_log_at_load;

extern "C" fn open_log_at_load() {
    // A hook guard, so the `open` of the log (which may bind to the shim's own
    // `open` hook) is not itself recorded.
    if let Some(_guard) = crate::reentrancy::HookGuard::acquire() {
        ensure_fd();
        // What the driver of the process before added is read here, and not
        // inside the first execution with an event, which may come late.
        log_size::look();
    }
}

/// Whether the log behind `fd` already holds the load marker as a line within
/// its first `MARKER_SCAN_BYTES`, written by another process with the shim (an
/// exec'd child of the target, an earlier run appending to the same log).
/// False when the log cannot be read. One stack buffer and `pread`, no heap.
fn log_holds_marker(fd: i32) -> bool {
    let mut buf = [0u8; 4096];
    // Bytes carried into the next read, so a marker split across two reads is
    // still seen whole, together with the byte before it.
    let carry = SHIM_LOADED_LINE.len();
    let mut held = 0usize;
    let mut buf_starts_file = true;
    let mut offset = 0usize;
    while offset < MARKER_SCAN_BYTES {
        let want = (buf.len() - held).min(MARKER_SCAN_BYTES - offset);
        // SAFETY: the destination is the unused tail of `buf`, at least
        // `want` bytes long.
        let n = unsafe {
            libc::pread(
                fd,
                buf[held..].as_mut_ptr().cast(),
                want,
                offset as libc::off_t,
            )
        };
        if n <= 0 {
            return false;
        }
        offset += n as usize;
        let filled = held + n as usize;
        if holds_marker_line(&buf[..filled], buf_starts_file) {
            return true;
        }
        if filled > carry {
            buf.copy_within(filled - carry..filled, 0);
            held = carry;
            buf_starts_file = false;
        } else {
            held = filled;
        }
    }
    false
}

/// Whether `bytes` holds the marker line at the start of a line: right after a
/// newline, or at index 0 when `bytes` starts the file. A marker at index 0 of
/// a later window lies wholly in the previous one, where it was checked
/// together with the byte before it.
fn holds_marker_line(bytes: &[u8], starts_file: bool) -> bool {
    bytes
        .windows(SHIM_LOADED_LINE.len())
        .enumerate()
        .any(|(at, window)| {
            window == SHIM_LOADED_LINE
                && if at == 0 {
                    starts_file
                } else {
                    bytes[at - 1] == b'\n'
                }
        })
}

/// Open the log with read access too, so [`log_holds_marker`] can look into
/// it; a log that is only writable is opened write-only.
fn open_log(path: &CString) -> i32 {
    let flags = libc::O_APPEND | libc::O_CREAT | libc::O_CLOEXEC;
    // SAFETY: `path` is a NUL-terminated C string.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | flags, 0o644) };
    if fd >= 0 {
        return fd;
    }
    // SAFETY: as above.
    unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | flags, 0o644) }
}

/// The log fd, opened on the first call in this process. That first open
/// writes the load marker, unless the log already holds one, before the event
/// that caused the open: glibc runs the constructors of a program's other
/// libraries, and of any library preloaded after the shim, before the shim's
/// own, with the shim's hooks already bound, so a hooked call there (libgomp
/// and GLib read their settings with `getenv`) can open the log before the
/// shim's constructor runs. A forked child inherits the open fd and writes no
/// second marker; an exec'd one finds the marker already in the log. Two
/// processes starting at the same moment may both write it, which consumers
/// tolerate.
fn ensure_fd() -> i32 {
    let cached = LOG_FD.load(Ordering::Relaxed);
    if cached != FD_UNINITIALIZED {
        return cached;
    }
    // Opening the log and looking into it may fail on the way (a log only
    // writable fails the read-write open and then `pread`, a FIFO fails
    // `pread`), and the caller may be the shim's constructor or a hook that
    // leaves `errno` alone: the program must see the `errno` it had.
    let _errno = ErrnoKept::now();
    // Open the log file. Use libc directly so we don't accidentally
    // wind up inside our own hooked open() (which would recurse).
    let path = match std::env::var_os("BHF_RUNTRACE_LOG") {
        Some(p) => p,
        None => {
            LOG_FD.store(FD_DISABLED, Ordering::Relaxed);
            return FD_DISABLED;
        }
    };
    // Process-scope the shim: a crash makes the statically linked sanitizer
    // spawn an external symbolizer (llvm-symbolizer / addr2line) which inherits
    // our LD_PRELOAD *and* the shared BHF_RUNTRACE_LOG path. Without this
    // gate the symbolizer's own getenv/open probes (OPENSSL_*, LLVM_*,
    // ~/.cache/llvm-debuginfod, ...) would be appended to the TARGET's runtrace
    // and misreported as the target's faked env vars / missing deps. Detected
    // once, at first log-open, so the whole non-target child stays silent — and
    // the very event that triggered detection is dropped (this runs before the
    // write in `append`).
    if process_is_symbolizer() {
        LOG_FD.store(FD_DISABLED, Ordering::Relaxed);
        return FD_DISABLED;
    }
    let path_cstr = match CString::new(path.as_encoded_bytes()) {
        Ok(c) => c,
        Err(_) => {
            LOG_FD.store(FD_DISABLED, Ordering::Relaxed);
            return FD_DISABLED;
        }
    };
    let fd = open_log(&path_cstr);
    if fd < 0 {
        LOG_FD.store(FD_DISABLED, Ordering::Relaxed);
        return FD_DISABLED;
    }
    // Two threads may both get here first; the one that stores its fd marks
    // the log, the other closes its own and uses the stored one.
    if let Err(stored) =
        LOG_FD.compare_exchange(FD_UNINITIALIZED, fd, Ordering::AcqRel, Ordering::Acquire)
    {
        // SAFETY: `fd` is this call's own, unshared descriptor.
        unsafe {
            libc::close(fd);
        }
        return stored;
    }
    let fresh = !log_holds_marker(fd);
    seen::attach(path_cstr.as_bytes(), fresh);
    if fresh {
        append(SHIM_LOADED_LINE);
    }
    fd
}

/// The calling thread's `errno`, put back when this is dropped.
pub(crate) struct ErrnoKept(libc::c_int);

impl ErrnoKept {
    pub(crate) fn now() -> Self {
        // SAFETY: `__errno_location` returns the calling thread's errno slot.
        Self(unsafe { *libc::__errno_location() })
    }
}

impl Drop for ErrnoKept {
    fn drop(&mut self) {
        // SAFETY: as in `now`.
        unsafe { *libc::__errno_location() = self.0 };
    }
}

/// True when THIS process is a crash-symbolizer helper the sanitizer spawned
/// (llvm-symbolizer / addr2line / …), read once from `/proc/self/cmdline`.
/// Signal-safe: a single stack buffer and three raw libc syscalls, no heap.
/// `libc::open` here either binds to our own `open` hook — which short-circuits
/// without logging because a hook is already active when `ensure_fd` runs — or
/// to the real `open`; either way the probe is never itself recorded.
fn process_is_symbolizer() -> bool {
    let fd = unsafe {
        libc::open(
            c"/proc/self/cmdline".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }
    let mut buf = [0u8; 256];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    unsafe {
        libc::close(fd);
    }
    if n <= 0 {
        return false;
    }
    let n = n as usize;
    // argv[0] is the first NUL-delimited field of /proc/self/cmdline.
    let arg0 = match buf[..n].iter().position(|&b| b == 0) {
        Some(i) => &buf[..i],
        None => &buf[..n],
    };
    let base = match arg0.iter().rposition(|&b| b == b'/') {
        Some(i) => &arg0[i + 1..],
        None => arg0,
    };
    basename_is_symbolizer(base)
}

/// Whether a process basename is one of the sanitizer's symbolization helpers.
/// Versioned forms (`llvm-symbolizer-17`) match via the `llvm-` prefixes.
fn basename_is_symbolizer(base: &[u8]) -> bool {
    base == b"addr2line"
        || base == b"atos"
        || base.starts_with(b"llvm-symbolizer")
        || base.starts_with(b"llvm-addr2line")
}

/// What ends every event.
const END: &[u8] = b"}\n";
/// Room a string leaves for the numbers that may follow it.
const NUMBERS: usize = 96;

/// Stack-allocated JSON line builder. Use `Builder::new(b"open")` to
/// start, then `.field_str` / `.field_i64` / `.field_null`, finally
/// `.emit()` to flush. The event is one whole JSON line however long its
/// values are: a string is cut where it would leave no room for the rest.
///
/// Nothing here moves a builder that holds bytes, because a move copies all of
/// the buffer: `new` leaves it empty, and `emit` borrows it.
pub struct Builder<'a> {
    buf: MaybeUninit<[u8; EVENT_BUFFER_SIZE]>,
    /// How much of `buf` is written.
    len: usize,
    /// The event's name, written with its first field.
    name: &'a [u8],
    /// Whether the event is recorded at all; every call does nothing if not.
    on: bool,
    /// What the event is, where the log takes only some.
    key: Option<EventKey>,
}

impl<'a> Builder<'a> {
    pub fn new(event_name: &'a [u8]) -> Self {
        crate::fakes::input_file::follow();
        // Nothing before the target is entered, when the harness asks (#300).
        let wanted = if crate::gate::recording() {
            execution_log::wanted()
        } else {
            Wanted::Nothing
        };
        Self {
            buf: MaybeUninit::uninit(),
            len: 0,
            name: event_name,
            on: wanted != Wanted::Nothing,
            key: (wanted == Wanted::LineAndKey).then(|| EventKey::new(event_name)),
        }
    }

    /// Write the start of the event, unless it is there.
    fn begin(&mut self) {
        if self.len == 0 {
            self.put(b"{\"e\":");
            self.put_string(self.name);
        }
    }

    /// Add the API the event is about, as `"a"`.
    pub fn field_api(&mut self, name: &[u8]) {
        if self.open_field(b"a", 2) {
            self.put_string(name);
            if let Some(key) = &mut self.key {
                key.api(name);
            }
        }
    }

    /// Add a `"key":"value"` pair.
    pub fn field_str(&mut self, key: &[u8], value: &[u8]) {
        if self.open_field(key, 2) {
            // Two values bhf reads as one are one subject.
            let logged = self.put_string(value);
            if let Some(event) = &mut self.key {
                event.string(key, &value[..logged]);
            }
        }
    }

    /// Add a `"key":<integer>` pair.
    pub fn field_i64(&mut self, key: &[u8], value: i64) {
        let mut digits = [0u8; 20];
        let digits = decimal(value, &mut digits);
        if self.open_field(key, digits.len()) {
            self.put(digits);
            if let Some(event) = &mut self.key {
                event.number(key, value);
            }
        }
    }

    pub fn field_null(&mut self, key: &[u8]) {
        if self.open_field(key, 4) {
            self.put(b"null");
            if let Some(event) = &mut self.key {
                event.null(key);
            }
        }
    }

    /// Add where in the input the event's subject, written before, came from
    /// that reached a `sink`: `"u":1` and the offset `"o"`. `find` looks for it
    /// and returns offset and length; an event of a subject that is not in the
    /// input has neither.
    pub fn field_taint(&mut self, sink: SinkClass, find: impl FnOnce() -> Option<(usize, usize)>) {
        if !self.on {
            return;
        }
        let span = find();
        let tainted = match &mut self.key {
            Some(key) => key.settle_taint(sink, span.is_some()),
            None => span.is_some(),
        };
        if let (true, Some((offset, _len))) = (tainted, span) {
            self.field_i64(b"u", 1);
            self.field_i64(b"o", offset as i64);
        }
    }

    /// Log the event. The builder is done with it.
    pub fn emit(&mut self) {
        if std::mem::take(&mut self.on) {
            self.begin();
            self.put(END);
            execution_log::append(self.line(), self.key.as_ref());
        }
    }

    fn line(&self) -> &[u8] {
        // SAFETY: the first `len` bytes are written, by `put`.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast(), self.len) }
    }

    fn room(&self) -> usize {
        EVENT_BUFFER_SIZE - self.len
    }

    /// Add `bytes`; nothing where they do not fit. Inlined, so that the few
    /// bytes of a constant are stored without a call.
    #[inline(always)]
    fn put(&mut self, bytes: &[u8]) {
        if bytes.len() > self.room() {
            return;
        }
        // SAFETY: the bytes fit behind the first `len`.
        unsafe {
            let end = self.buf.as_mut_ptr().cast::<u8>().add(self.len);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), end, bytes.len());
        }
        self.len += bytes.len();
    }

    /// Start a field whose value takes at least `value` bytes; false, with
    /// nothing written, where that and the end of the event no longer fit.
    fn open_field(&mut self, key: &[u8], value: usize) -> bool {
        if !self.on {
            return false;
        }
        self.begin();
        let fits = key.len() + 4 + value + END.len() <= self.room();
        if fits {
            self.put(b",\"");
            self.put(key);
            self.put(b"\":");
        }
        fits
    }

    /// Write `value` as a JSON string, or the start of it: at most three
    /// quarters of the free room, so that a second long string says something
    /// too. Returns how many bytes of `value` that is.
    fn put_string(&mut self, value: &[u8]) -> usize {
        self.put(b"\"");
        let limit = self.len + self.room().saturating_sub(NUMBERS) / 4 * 3;
        let mut rest = value;
        while let Some(&byte) = rest.first() {
            let free = &rest[..rest.len().min(limit - self.len)];
            let plain = free.iter().take_while(|b| is_plain(**b)).count();
            if plain > 0 {
                self.put(&rest[..plain]);
                rest = &rest[plain..];
                continue;
            }
            let mut escape = *b"\\u00__";
            let escape = escaped(byte, &mut escape);
            if is_plain(byte) || self.len + escape.len() > limit {
                break;
            }
            self.put(escape);
            rest = &rest[1..];
        }
        self.put(b"\"");
        value.len() - rest.len()
    }
}

/// Whether a byte stands for itself in a JSON string.
fn is_plain(byte: u8) -> bool {
    matches!(byte, 0x20..=0x7e) && byte != b'"' && byte != b'\\'
}

/// How a byte that does not is written, using `unicode` for `\u00XX`.
fn escaped(byte: u8, unicode: &mut [u8; 6]) -> &[u8] {
    match byte {
        b'"' => b"\\\"",
        b'\\' => b"\\\\",
        b'\n' => b"\\n",
        b'\r' => b"\\r",
        b'\t' => b"\\t",
        _ => {
            unicode[4] = hex_digit(byte >> 4);
            unicode[5] = hex_digit(byte & 0xf);
            unicode
        }
    }
}

/// `value` in decimal, at the end of `space`.
fn decimal(value: i64, space: &mut [u8; 20]) -> &[u8] {
    let mut rest = value.unsigned_abs();
    let mut at = space.len();
    loop {
        at -= 1;
        space[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if value < 0 {
        at -= 1;
        space[at] = b'-';
    }
    &space[at..]
}

fn hex_digit(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + n - 10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line of the event `name` with the fields `fill` adds. Not through
    /// `emit`, which writes to the log.
    fn line(name: &[u8], fill: impl FnOnce(&mut Builder)) -> String {
        let mut builder = Builder {
            buf: MaybeUninit::uninit(),
            len: 0,
            name,
            on: true,
            key: None,
        };
        fill(&mut builder);
        builder.begin();
        builder.put(END);
        String::from_utf8(builder.line().to_vec()).unwrap()
    }

    #[test]
    fn builder_renders_simple_event() {
        let out = line(b"getenv", |b| {
            b.field_str(b"n", b"FOO_HOME");
            b.field_null(b"r");
        });
        assert_eq!(out, "{\"e\":\"getenv\",\"n\":\"FOO_HOME\",\"r\":null}\n");
    }

    #[test]
    fn builder_renders_integers() {
        let out = line(b"open", |b| {
            b.field_str(b"p", b"/etc/foo");
            b.field_i64(b"r", -1);
            b.field_i64(b"n", 0);
            b.field_i64(b"d", i64::MIN);
        });
        assert_eq!(
            out,
            "{\"e\":\"open\",\"p\":\"/etc/foo\",\"r\":-1,\"n\":0,\"d\":-9223372036854775808}\n"
        );
    }

    #[test]
    fn builder_renders_where_a_tainted_value_came_from() {
        let with = |span| {
            line(b"lib_load", |b| {
                b.field_taint(SinkClass::LibraryLoad, || span)
            })
        };
        assert_eq!(with(Some((7, 4))), "{\"e\":\"lib_load\",\"u\":1,\"o\":7}\n");
        assert_eq!(with(None), "{\"e\":\"lib_load\"}\n");
    }

    #[test]
    fn builder_escapes_what_a_json_string_may_not_hold() {
        let value: Vec<u8> = (0..=255).collect();
        let out = line(b"open", |b| b.field_str(b"p", &value));
        let event: serde_json::Value = serde_json::from_str(&out).unwrap();
        let read: Vec<u32> = event["p"]
            .as_str()
            .unwrap()
            .chars()
            .map(u32::from)
            .collect();
        assert_eq!(read, (0..=255).collect::<Vec<u32>>());
    }

    /// An event whose strings do not fit is still a line of its own with every
    /// field: a line without its end would take the next event with it.
    #[test]
    fn an_event_too_long_for_the_buffer_is_cut_inside_its_strings() {
        for byte in [b'a', b'"', b'\n', 0x01, 0xff] {
            let long = vec![byte; EVENT_BUFFER_SIZE * 2];
            let out = line(b"assertion_failed", |b| {
                b.field_api(b"__assert_fail");
                b.field_str(b"x", &long);
                b.field_str(b"f", &long);
                b.field_i64(b"n", i64::MIN);
                b.field_str(b"g", b"parse");
                b.field_i64(b"r", i64::MIN);
            });
            assert!(out.len() <= EVENT_BUFFER_SIZE);
            assert!(out.ends_with("}\n"), "{out}");
            let event: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(event["a"], "__assert_fail");
            assert_eq!(event["g"], "parse");
            assert_eq!(event["n"], i64::MIN);
            assert_eq!(event["r"], i64::MIN);
            let kept = |field: &str| event[field].as_str().unwrap().chars().count();
            assert!(kept("x") > 400 && kept("f") > 100, "{out}");
        }
    }

    /// Whatever fields come, the event ends as one.
    #[test]
    fn an_event_with_no_room_left_leaves_fields_out() {
        let out = line(b"open", |b| {
            for _ in 0..500 {
                b.field_str(b"p", b"/etc/foo");
                b.field_i64(b"r", 1 << 40);
                b.field_null(b"n");
            }
        });
        assert!(out.len() <= EVENT_BUFFER_SIZE && out.ends_with("}\n"));
        serde_json::from_str::<serde_json::Value>(&out).unwrap();
    }

    #[test]
    fn symbolizer_basenames_are_recognized() {
        assert!(basename_is_symbolizer(b"llvm-symbolizer"));
        assert!(basename_is_symbolizer(b"llvm-symbolizer-17"));
        assert!(basename_is_symbolizer(b"addr2line"));
        assert!(basename_is_symbolizer(b"llvm-addr2line"));
        assert!(basename_is_symbolizer(b"atos"));
        // A genuine fuzz target binary is not a symbolizer.
        assert!(!basename_is_symbolizer(b"my_target_fuzzer"));
        assert!(!basename_is_symbolizer(b"parse"));
        assert!(!basename_is_symbolizer(b""));
    }

    /// Lines of all lengths around that of the buffer, so that each part of a
    /// comparison and of an event is once at its end.
    #[test]
    fn events_are_counted_without_the_comparisons_between_them() {
        use std::os::fd::AsRawFd;
        let comparison = |n: usize| {
            format!(
                "{{\"e\":\"cmplog\",\"a\":\"{}\",\"b\":\"\"}}\n",
                "0".repeat(n % 97)
            )
        };
        let event = |n: usize| {
            format!(
                "{{\"e\":\"open\",\"p\":\"{}{{}}\"}}\n",
                "x".repeat(n * 7 % 4000)
            )
        };
        let (mut log, mut parts) = (String::new(), vec![(0, 0)]);
        let mut events = 0;
        for n in 0..3_000 {
            let line = if n % 5 == 0 { event(n) } else { comparison(n) };
            events += if n % 5 == 0 { line.len() } else { 0 };
            log.push_str(&line);
            parts.push((log.len(), events));
        }
        let mut file = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut file, log.as_bytes()).unwrap();
        for (from, before) in parts.into_iter().step_by(101) {
            let counted = count_events(file.as_raw_fd(), from as u64);
            let expected = (log.len() as u64, (events - before) as u64);
            assert_eq!(counted, Some(expected), "from {from}");
        }
        assert_eq!(count_events(-1, 0), None);
    }

    /// Whether the shim would find a marker in a log holding `bytes`.
    fn log_with(bytes: &[u8]) -> bool {
        use std::os::fd::AsRawFd;
        // Removed when this scope ends.
        let path_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let path = path_tmp.path().join(format!(
            "bhf-shim-marker-scan-{}-{}",
            std::process::id(),
            bytes.len()
        ));
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let found = log_holds_marker(file.as_raw_fd());
        let _ = std::fs::remove_file(&path);
        found
    }

    #[test]
    fn a_marker_is_found_as_a_whole_line_within_the_scanned_window() {
        let marker = line(SHIM_LOADED_EVENT.as_bytes(), |_| {});
        assert_eq!(marker.as_bytes(), SHIM_LOADED_LINE);

        let record = b"{\"e\":\"cmplog\",\"a\":\"00\",\"b\":\"01\"}\n";
        assert!(!log_with(b""), "an empty log");
        assert!(!log_with(record), "a log of other records");
        assert!(log_with(SHIM_LOADED_LINE), "a log the marker starts");
        assert!(
            log_with(&[&record[..], SHIM_LOADED_LINE].concat()),
            "a marker after another record"
        );
        assert!(
            !log_with(&[b"{\"x\":1}".as_slice(), SHIM_LOADED_LINE].concat()),
            "the marker's bytes in the middle of a line"
        );
        assert!(
            !log_with(&SHIM_LOADED_LINE[..SHIM_LOADED_LINE.len() - 1]),
            "a marker without its newline"
        );
        // A marker split across two reads, at every offset around the edge.
        for split in 0..=SHIM_LOADED_LINE.len() + 1 {
            let mut log = vec![b' '; EVENT_BUFFER_SIZE - split - 1];
            log.push(b'\n');
            log.extend_from_slice(SHIM_LOADED_LINE);
            assert!(
                log_with(&log),
                "a marker split {split} bytes before a read's end"
            );
        }
        // The scan covers the window bhf reads, and no further.
        let mut last = vec![b' '; MARKER_SCAN_BYTES - SHIM_LOADED_LINE.len() - 1];
        last.push(b'\n');
        last.extend_from_slice(SHIM_LOADED_LINE);
        assert!(log_with(&last), "a marker that ends the window");
        let mut beyond = vec![b' '; MARKER_SCAN_BYTES - SHIM_LOADED_LINE.len()];
        beyond.push(b'\n');
        beyond.extend_from_slice(SHIM_LOADED_LINE);
        assert!(!log_with(&beyond), "a marker past the window");
    }
}
