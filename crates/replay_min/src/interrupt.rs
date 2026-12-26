// SPDX-License-Identifier: Apache-2.0

//! What bhf does when it is told to stop: by SIGINT, SIGTERM or SIGHUP, or by
//! Ctrl-C, Ctrl-Break or the closing of its console on Windows.
//!
//! It ends by the signal, as a program that does not handle it does, after it
//! killed the process groups it had started
//! ([`crate::process::guard_process_group`]) and removed the files that are of
//! no use without it ([`remove_when_stopped`]). A signal whose disposition is
//! not the default (one ignored under `nohup`) is left alone. On Windows all that
//! it started ends with it ([`end_with_all_that_was_started`]).
//!
//! A command with results to save calls [`finish_first`]. The first signal then
//! only sets [`requested`], for the command's loop to see, and the process ends
//! by the signal once the command is through ([`end_if_requested`]), at a later
//! signal, or when the time it has for it is up.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// How many process groups, and how many files, a stopping signal takes along.
pub const SLOTS: usize = 64;

/// A request that comes this soon after the first is the first one again.
/// `timeout` signals its command and then the command's process group, and a
/// terminal's Ctrl-C reaches the workers of a campaign beside the parent, which
/// tells them to stop too.
const SAME_REQUEST: Duration = Duration::from_secs(1);

/// The seconds a command that finishes first has for it, or 0: a request ends
/// the process at once.
static FINISH_WITHIN: AtomicU32 = AtomicU32::new(0);
/// The first request to stop: the milliseconds the clock said, and below them
/// in [`SIGNAL_BITS`] the signal. 0 before there is one.
static REQUESTED: AtomicU64 = AtomicU64::new(0);
const SIGNAL_BITS: u32 = 8;
/// [`requested`], for what takes a flag ([`flag`]).
static STOPPING: AtomicBool = AtomicBool::new(false);

/// While it lives, the first request to stop only sets [`requested`]. A command
/// that got one is still to finish when this has dropped.
#[must_use]
#[derive(Debug)]
pub struct FinishesFirst(());

/// Have the first request to stop only set [`requested`] for as long as the
/// result lives: what this command has found is still to be saved, and it has
/// `within` for that.
pub fn finish_first(within: Duration) -> FinishesFirst {
    platform::install();
    let seconds = u32::try_from(within.as_secs()).unwrap_or(u32::MAX).max(1);
    FINISH_WITHIN.store(seconds, Ordering::SeqCst);
    FinishesFirst(())
}

impl Drop for FinishesFirst {
    fn drop(&mut self) {
        FINISH_WITHIN.store(0, Ordering::SeqCst);
    }
}

/// Whether bhf was asked to stop, and the command is to finish what it does.
pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed) != 0
}

/// A flag that is set as soon as bhf was asked to stop ([`requested`]), for what is
/// given one to be cancelled by.
pub fn flag() -> &'static AtomicBool {
    &STOPPING
}

/// End the process as the request to stop does, if there was one: the command
/// is through.
pub fn end_if_requested() {
    use std::io::Write as _;
    let request = REQUESTED.load(Ordering::SeqCst);
    if request != 0 {
        let _ = std::io::stdout().flush();
        platform::end_by(signal_of(request));
    }
}

fn signal_of(request: u64) -> i32 {
    (request & ((1 << SIGNAL_BITS) - 1)) as i32
}

/// What a request to stop comes to.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// The process ends now.
    End,
    /// The command finishes first, and has this many seconds for it.
    Finish(u32),
    /// The command is finishing already, and this is the same request.
    Finishing,
}

/// Take a request to stop, at `now` in milliseconds. A signal handler's: only
/// atomics.
fn request(signal: i32, now: u64) -> Request {
    let seconds = FINISH_WITHIN.load(Ordering::SeqCst);
    let first = if seconds == 0 {
        REQUESTED.load(Ordering::SeqCst)
    } else {
        let this = now << SIGNAL_BITS | signal as u64;
        match REQUESTED.compare_exchange(0, this, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {
                STOPPING.store(true, Ordering::SeqCst);
                return Request::Finish(seconds);
            }
            Err(first) => first,
        }
    };
    let since = now.saturating_sub(first >> SIGNAL_BITS);
    if first != 0 && u128::from(since) < SAME_REQUEST.as_millis() {
        Request::Finishing
    } else {
        Request::End
    }
}

/// A file that is removed when bhf is stopped, until this drops. Dropping it
/// does not remove the file.
#[derive(Debug)]
pub struct RemovedWhenStopped {
    slot: Option<usize>,
}

/// Have `path` removed when a signal ends bhf. At most [`SLOTS`] are at once.
pub fn remove_when_stopped(path: &Path) -> RemovedWhenStopped {
    platform::install();
    RemovedWhenStopped {
        slot: platform::hold_file(path),
    }
}

impl Drop for RemovedWhenStopped {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            platform::release_file(slot);
        }
    }
}

/// Have a console event end all that this process has started from now on, too. Those
/// processes are in consoles of their own, where no event reaches them.
///
/// To be called before anything else handles console events: the handler that was
/// added last is asked first, and the one added here ends the process.
#[cfg(windows)]
pub fn end_with_all_that_was_started() {
    platform::install();
}

/// Have the process group `pgid` killed when a signal ends bhf, until
/// [`release_group`]. `None` when there is no slot left.
#[cfg(unix)]
pub(crate) fn hold_group(pgid: i32) -> Option<usize> {
    platform::install();
    platform::hold_group(pgid)
}

#[cfg(unix)]
pub(crate) fn release_group(slot: usize) {
    platform::GROUPS[slot].store(0, Ordering::SeqCst);
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn holds_group(pgid: i32) -> bool {
    platform::GROUPS
        .iter()
        .any(|slot| slot.load(Ordering::SeqCst) == pgid)
}

#[cfg(unix)]
mod platform {
    use super::{request, signal_of, Request, REQUESTED, SLOTS};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
    use std::sync::Once;

    // Lock-free: the handler may run while a thread takes or gives back a
    // slot, and whichever of the two takes a path out of one first owns it.
    pub(super) static GROUPS: [AtomicI32; SLOTS] = [const { AtomicI32::new(0) }; SLOTS];
    static FILES: [AtomicPtr<libc::c_char>; SLOTS] = [const { AtomicPtr::new(null_mut()) }; SLOTS];

    pub(super) fn hold_group(pgid: i32) -> Option<usize> {
        GROUPS.iter().position(|slot| {
            slot.compare_exchange(0, pgid, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        })
    }

    pub(super) fn hold_file(path: &Path) -> Option<usize> {
        let raw = CString::new(path.as_os_str().as_bytes()).ok()?.into_raw();
        let slot = FILES.iter().position(|slot| {
            slot.compare_exchange(null_mut(), raw, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        });
        if slot.is_none() {
            // SAFETY: `raw` came from `into_raw` and no slot holds it.
            drop(unsafe { CString::from_raw(raw) });
        }
        slot
    }

    pub(super) fn release_file(slot: usize) {
        let raw = FILES[slot].swap(null_mut(), Ordering::SeqCst);
        if !raw.is_null() {
            // SAFETY: the swap took the only copy of a pointer `hold_file`
            // made with `into_raw`.
            drop(unsafe { CString::from_raw(raw) });
        }
    }

    /// Handle each stopping signal whose disposition is the default.
    pub(super) fn install() {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                // SAFETY: reads the disposition into a zeroed struct.
                let previous = unsafe {
                    let mut previous: libc::sigaction = std::mem::zeroed();
                    let read = libc::sigaction(signal, std::ptr::null(), &mut previous);
                    (read == 0).then_some(previous.sa_sigaction)
                };
                if previous == Some(libc::SIG_DFL) {
                    handle(signal, on_signal);
                }
            }
        });
    }

    fn handle(signal: libc::c_int, handler: extern "C" fn(libc::c_int)) {
        // SAFETY: async-signal-safe calls on a zeroed struct; the handlers only
        // make such calls too.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as usize;
            // The process goes on after a first request: what it was waiting
            // for is not to fail over it.
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, null_mut());
        }
    }

    extern "C" fn on_signal(signal: libc::c_int) {
        // SAFETY: clock_gettime is async-signal-safe, and the struct zeroed.
        let now = unsafe {
            let mut now: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
            now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
        };
        match request(signal, now) {
            Request::End => end_by(signal),
            Request::Finishing => {}
            Request::Finish(seconds) => {
                handle(libc::SIGALRM, on_alarm);
                // SAFETY: alarm is async-signal-safe.
                unsafe { libc::alarm(seconds) };
            }
        }
    }

    /// The command did not get through in time.
    extern "C" fn on_alarm(_: libc::c_int) {
        end_by(signal_of(REQUESTED.load(Ordering::SeqCst)));
    }

    /// Kill the process groups, remove the files and end by `signal`: at once,
    /// or when its handler returns. Only async-signal-safe calls.
    pub(super) fn end_by(signal: libc::c_int) {
        for slot in &GROUPS {
            let pgid = slot.load(Ordering::SeqCst);
            if pgid > 0 {
                // SAFETY: kill is async-signal-safe.
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
            }
        }
        for slot in &FILES {
            let raw = slot.swap(null_mut(), Ordering::SeqCst);
            if !raw.is_null() {
                // SAFETY: a NUL-terminated path; unlink is async-signal-safe.
                unsafe { libc::unlink(raw) };
            }
        }
        // SAFETY: sigaction and raise are async-signal-safe, and the struct is
        // zeroed.
        unsafe {
            let mut default: libc::sigaction = std::mem::zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(signal, &default, null_mut());
            libc::raise(signal);
        }
    }
}

/// On Windows a file that is mapped cannot be removed: there are only the processes.
#[cfg(windows)]
mod platform {
    use super::{request, Request};
    use std::path::Path;
    use std::sync::Once;
    use std::time::Duration;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount64() -> u64;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    /// `STATUS_CONTROL_C_EXIT`, the exit code of a process Ctrl-C ended.
    const ENDED: i32 = 0xC000_013A_u32 as i32;

    pub(super) fn hold_file(_path: &Path) -> Option<usize> {
        None
    }

    pub(super) fn release_file(_slot: usize) {}

    pub(super) fn install() {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            crate::job::hold_all();
            // SAFETY: a handler that is valid for the life of the process.
            unsafe { SetConsoleCtrlHandler(Some(on_console), 1) };
        });
    }

    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;

    /// Runs in a thread of its own for every event, but not before the one for the
    /// last event has returned.
    unsafe extern "system" fn on_console(event: u32) -> i32 {
        // Ctrl-C is event 0, and a request is not.
        match request(event as i32 + 1, GetTickCount64()) {
            Request::End => {
                crate::job::end_all(ENDED as u32);
                // The default handler ends the process, if that did not.
                0
            }
            Request::Finishing => 1,
            Request::Finish(seconds) => {
                let end_later = move || {
                    std::thread::sleep(Duration::from_secs(u64::from(seconds)));
                    end_by(event as i32);
                };
                if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
                    std::thread::spawn(end_later);
                } else {
                    // A process whose console closes has until this returns.
                    end_later();
                }
                1
            }
        }
    }

    pub(super) fn end_by(_event: i32) {
        crate::job::end_all(ENDED as u32);
        std::process::exit(ENDED);
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use std::path::Path;

    pub(super) fn install() {}

    pub(super) fn hold_file(_path: &Path) -> Option<usize> {
        None
    }

    pub(super) fn release_file(_slot: usize) {}

    pub(super) fn end_by(_signal: i32) {}
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::process::{guard_process_group, isolate_process_group};
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    /// How long the parts that finish first have for it.
    const WITHIN: Duration = Duration::from_secs(4);

    /// Names the part the re-executed test binary plays, with a file it is to
    /// have removed.
    const PART: &str = "BHF_INTERRUPT_TEST_PART";
    const FILE: &str = "BHF_INTERRUPT_TEST_FILE";

    /// Not a test of its own: what the tests below run in a process of its own,
    /// to signal it.
    #[test]
    fn part() {
        let Ok(part) = std::env::var(PART) else {
            return;
        };
        let file = std::env::var(FILE).unwrap();
        std::fs::write(&file, b"x").unwrap();
        let _file = remove_when_stopped(Path::new(&file));
        let mut sleeper = Command::new("sleep");
        sleeper.arg("300");
        isolate_process_group(&mut sleeper);
        let mut sleeper = sleeper.spawn().unwrap();
        let group = guard_process_group(&sleeper);
        let mut finishes_first = (part != "ends at once").then(|| finish_first(WITHIN));
        if part == "is through" {
            finishes_first = None;
        }
        // On stderr, which the test harness captures nothing of.
        use std::io::Write as _;
        let say = |line: &str| {
            let mut stderr = std::io::stderr().lock();
            writeln!(stderr, "{line}").unwrap();
        };
        say(&format!("ready {}", sleeper.id()));
        let until = Instant::now() + Duration::from_secs(60);
        while !requested() || part == "hangs" {
            assert!(Instant::now() < until, "no signal came");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(finishes_first);
        say("finishing");
        std::thread::sleep(Duration::from_millis(300));
        say("through");
        end_if_requested();
        say("still here");
        drop(group);
        sleeper.wait().unwrap();
    }

    struct Part {
        child: Child,
        lines: std::io::Lines<BufReader<std::process::ChildStderr>>,
        sleeper: i32,
        file: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    fn play(part: &str) -> Part {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("map.shm");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "interrupt::tests::part", "--nocapture"])
            .env(PART, part)
            .env(FILE, &file)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready = lines.next().unwrap().unwrap();
        let sleeper = ready.strip_prefix("ready ").unwrap().parse().unwrap();
        assert!(file.is_file() && alive(sleeper));
        Part {
            child,
            lines,
            sleeper,
            file,
            _dir: dir,
        }
    }

    fn alive(pid: i32) -> bool {
        // A zombie nobody has reaped yet is not.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z "))
    }

    impl Part {
        fn signal(&self, signal: i32) {
            // SAFETY: a child this test owns and has not reaped.
            assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
        }

        /// The signal that ended it, and what it still said. The process group
        /// and the file it held are gone either way.
        fn end(mut self) -> (Option<i32>, Vec<String>) {
            let status = self.child.wait().unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            while alive(self.sleeper) {
                assert!(Instant::now() < until, "the group was left running");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!self.file.exists(), "the file was left");
            (status.signal(), self.lines.map(Result::unwrap).collect())
        }
    }

    #[test]
    fn a_signal_ends_the_process_its_groups_and_its_files() {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // And one that finished first is like any other after it.
            for part in ["ends at once", "is through"] {
                let part = play(part);
                part.signal(signal);
                assert_eq!(part.end(), (Some(signal), Vec::new()));
            }
        }
    }

    #[test]
    fn a_command_that_finishes_first_gets_through_and_then_ends_by_the_signal() {
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let mut part = play("finishes");
            part.signal(signal);
            assert_eq!(part.lines.next().unwrap().unwrap(), "finishing");
            // The same request, come twice, is no other one now either.
            part.signal(signal);
            assert_eq!(part.end(), (Some(signal), vec!["through".to_owned()]));
        }
    }

    /// One right after the first is the same request, come twice.
    #[test]
    fn a_later_signal_ends_a_command_that_is_finishing() {
        let mut part = play("hangs");
        let since = Instant::now();
        part.signal(libc::SIGINT);
        std::thread::sleep(Duration::from_millis(100));
        part.signal(libc::SIGTERM);
        std::thread::sleep(SAME_REQUEST + Duration::from_millis(200));
        assert_eq!(part.child.try_wait().unwrap(), None, "it goes on finishing");
        part.signal(libc::SIGTERM);
        assert_eq!(part.end(), (Some(libc::SIGTERM), Vec::new()));
        assert!(since.elapsed() < WITHIN, "{:?}", since.elapsed());
    }

    #[test]
    fn a_command_that_does_not_get_through_is_ended() {
        let part = play("hangs");
        let since = Instant::now();
        part.signal(libc::SIGTERM);
        assert_eq!(part.end(), (Some(libc::SIGTERM), Vec::new()));
        let took = since.elapsed();
        // An alarm counts whole seconds.
        assert!(took > WITHIN - Duration::from_secs(1), "{took:?}");
        assert!(took < WITHIN + Duration::from_secs(10), "{took:?}");
    }

    /// More files than there are slots for: the last ones are not covered, and
    /// a slot that was given back is taken again.
    #[test]
    fn slots_are_given_back() {
        let dir = tempfile::tempdir().unwrap();
        let held: Vec<_> = (0..SLOTS + 3)
            .map(|n| remove_when_stopped(&dir.path().join(n.to_string())))
            .collect();
        assert!(held.last().unwrap().slot.is_none());
        drop(held);
        assert!(remove_when_stopped(&dir.path().join("again"))
            .slot
            .is_some());
    }
}

#[cfg(all(test, windows))]
mod console_tests {
    use super::*;
    use crate::process::{guard_process_group, isolate_process_group};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    type Handle = *mut core::ffi::c_void;
    const CTRL_C: u32 = 0;
    const CTRL_BREAK: u32 = 1;
    /// `STATUS_CONTROL_C_EXIT`.
    const ENDED: i32 = 0xC000_013A_u32 as i32;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn FreeConsole() -> i32;
        fn AttachConsole(pid: u32) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    /// How long the parts that finish first have for it.
    const WITHIN: Duration = Duration::from_secs(6);
    /// Names the part the re-executed test binary plays.
    const PART: &str = "BHF_CONSOLE_TEST_PART";

    fn this_test(part: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "interrupt::console_tests::part", "--nocapture"])
            .env(PART, part)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // A console of its own, which no other test is in.
        isolate_process_group(&mut command);
        command
    }

    /// Not a test of its own: what the tests below run in processes of their own.
    #[test]
    fn part() {
        match std::env::var(PART).as_deref() {
            Err(_) => {}
            Ok(part) => match part.strip_prefix("presses ") {
                Some(keys) => press(keys),
                None if part == "ends" => std::thread::sleep(Duration::from_millis(20)),
                None => is_told_to_stop(part),
            },
        }
    }

    /// Press Ctrl-C or Ctrl-Break in the console of a process: `<pid> <event>`.
    fn press(keys: &str) {
        let (pid, event) = keys.split_once(' ').unwrap();
        let (pid, event) = (pid.parse().unwrap(), event.parse().unwrap());
        // SAFETY: plain calls about this process's own console.
        unsafe {
            FreeConsole();
            assert_ne!(AttachConsole(pid), 0, "{}", std::io::Error::last_os_error());
            SetConsoleCtrlHandler(Some(ignore), 1);
            assert_ne!(GenerateConsoleCtrlEvent(event, 0), 0);
        }
        // The console tells its processes one after another, this one first.
        std::thread::sleep(Duration::from_millis(500));
    }

    unsafe extern "system" fn ignore(_event: u32) -> i32 {
        1
    }

    fn is_told_to_stop(part: &str) {
        // SAFETY: heeds Ctrl-C, though whoever started the tests may not: that is
        // handed down.
        unsafe { SetConsoleCtrlHandler(None, 0) };
        end_with_all_that_was_started();
        let wait = || {
            let mut command = Command::new("ping");
            command.args(["-n", "300", "127.0.0.1"]);
            command.stdin(Stdio::null()).stdout(Stdio::null());
            isolate_process_group(&mut command);
            command.spawn().unwrap()
        };
        let (harness, tool) = (wait(), wait());
        let _guard = guard_process_group(&harness);
        if part == "starts others" {
            for _ in 0..3 {
                std::thread::spawn(|| loop {
                    assert!(this_test("ends").status().unwrap().success());
                });
            }
        }
        let finishes_first = (part != "ends at once").then(|| finish_first(WITHIN));
        // On stderr, which the test harness captures nothing of.
        let say = |line: &str| writeln!(std::io::stderr().lock(), "{line}").unwrap();
        say(&format!("ready {} {}", harness.id(), tool.id()));
        let until = Instant::now() + Duration::from_secs(60);
        while !requested() || part == "hangs" {
            assert!(Instant::now() < until, "nothing came");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(finishes_first);
        std::thread::sleep(Duration::from_millis(300));
        say("through");
        end_if_requested();
    }

    struct Part {
        child: Child,
        lines: std::io::Lines<BufReader<std::process::ChildStderr>>,
        started: Vec<OwnedHandle>,
    }

    fn play(part: &str) -> Part {
        let mut child = this_test(part).stderr(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready = lines.next().unwrap().unwrap();
        let started = ready.strip_prefix("ready ").unwrap().split(' ');
        let started = started.map(|pid| {
            // SAFETY: a new handle, which the value made of it owns.
            unsafe {
                let handle = OpenProcess(SYNCHRONIZE, 0, pid.parse().unwrap());
                assert!(!handle.is_null(), "{}", std::io::Error::last_os_error());
                OwnedHandle::from_raw_handle(handle.cast())
            }
        });
        let started = started.collect();
        Part {
            child,
            lines,
            started,
        }
    }

    impl Part {
        fn press(&self, event: u32) {
            let part = format!("presses {} {event}", self.child.id());
            assert!(this_test(&part).status().unwrap().success());
        }

        /// Its exit code, and what it still said. What it had started is gone.
        fn end(mut self) -> (Option<i32>, Vec<String>) {
            let status = self.child.wait().unwrap();
            for started in &self.started {
                // SAFETY: waits on a handle this value owns.
                let waited = unsafe { WaitForSingleObject(started.as_raw_handle().cast(), 5_000) };
                assert_eq!(waited, 0, "a process was left running");
            }
            (status.code(), self.lines.map(Result::unwrap).collect())
        }
    }

    #[test]
    fn an_event_ends_the_process_and_what_it_started() {
        for event in [CTRL_C, CTRL_BREAK] {
            let part = play("ends at once");
            part.press(event);
            assert_eq!(part.end(), (Some(ENDED), Vec::new()));
        }
    }

    #[test]
    fn a_command_that_finishes_first_gets_through_and_then_ends_as_told() {
        for event in [CTRL_C, CTRL_BREAK] {
            let part = play("finishes");
            part.press(event);
            assert_eq!(part.end(), (Some(ENDED), vec!["through".to_owned()]));
        }
    }

    #[test]
    fn a_later_event_ends_a_command_that_is_finishing() {
        let mut part = play("hangs");
        let since = Instant::now();
        part.press(CTRL_C);
        std::thread::sleep(SAME_REQUEST);
        assert_eq!(part.child.try_wait().unwrap(), None, "it goes on finishing");
        part.press(CTRL_C);
        assert_eq!(part.end(), (Some(ENDED), Vec::new()));
        assert!(since.elapsed() < WITHIN, "{:?}", since.elapsed());
    }

    /// A console tells all its processes, one after another, and stops at the first it
    /// cannot tell. The ones that bhf starts all the time are to be spared, and not to
    /// be in the way.
    #[test]
    fn an_event_reaches_bhf_and_none_of_the_processes_it_starts() {
        for _ in 0..3 {
            let part = play("starts others");
            part.press(CTRL_C);
            assert_eq!(part.end(), (Some(ENDED), vec!["through".to_owned()]));
        }
    }
}
