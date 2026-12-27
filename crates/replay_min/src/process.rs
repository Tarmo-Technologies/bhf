// SPDX-License-Identifier: Apache-2.0

//! Bounded runs of a harness (or a launcher in front of one): the child gets
//! its own process group, on Windows a job, so a timeout kills every process it
//! started. What it writes is read by [`crate::capture`].

use std::process::{Child, Command, ExitStatus};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long the threads that serve an exited child's pipes are waited for when
/// a process it started still holds them.
pub const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Start `command` in its own process group and, on Linux, have the kernel
/// kill it when the process that spawned it dies.
#[cfg(unix)]
pub fn isolate_process_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    #[cfg(target_os = "linux")]
    // SAFETY: prctl is async-signal-safe and touches no memory of the parent.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            Ok(())
        });
    }
}

/// Start `command` in a console of its own, without a window. A console tells its
/// processes about Ctrl-C one after another and stops at one that is just starting
/// or ending, so those that bhf starts all the time would keep it from bhf.
#[cfg(windows)]
pub fn isolate_process_group(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(OWN_CONSOLE);
}

/// `CREATE_NO_WINDOW`: the creation flag of [`isolate_process_group`], for a caller
/// that sets others too.
#[cfg(windows)]
pub const OWN_CONSOLE: u32 = 0x0800_0000;

#[cfg(not(any(unix, windows)))]
pub fn isolate_process_group(_command: &mut Command) {}

/// Do not let an emulated child write a core dump: a guest crash under
/// qemu-user makes qemu dump its own, huge address space, which takes
/// minutes.
#[cfg(unix)]
pub fn disable_core_dumps(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setrlimit is async-signal-safe and touches no memory of the
    // parent.
    unsafe {
        command.pre_exec(|| {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &none);
            Ok(())
        });
    }
}

#[cfg(not(unix))]
pub fn disable_core_dumps(_command: &mut Command) {}

/// Have a harness with bhf's C/C++ driver dump no core when it crashes, unless
/// the operator's environment says which (`BHF_CORE_DUMPS`). bhf reads the
/// report, never the dump, and a core pattern that pipes dumps to a collector,
/// as most distributions set, holds a crashed process for a tenth of a second
/// or more. The limit on a dump's size does not apply to a pipe.
pub fn dump_no_core(command: &mut Command) {
    dump_no_core_unless(command, std::env::var_os("BHF_CORE_DUMPS").as_deref());
}

fn dump_no_core_unless(command: &mut Command, operator: Option<&std::ffi::OsStr>) {
    if operator.is_none() {
        command.env("BHF_CORE_DUMPS", "0");
    }
}

/// Have Windows end a process at once that dies of an exception nobody handles, of
/// `abort()` or of a fast fail: this one and all that is started from now on. Its
/// error reporting looks into each first, which takes a second, and bhf reads how a
/// harness ended and what it said, never such a report. Nor is there a box then that
/// waits for somebody to read which DLL a harness misses. The operator's environment
/// can ask for what the system is set up to do, as elsewhere (`BHF_CORE_DUMPS`).
#[cfg(windows)]
pub fn die_unreported() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetErrorMode() -> u32;
        fn SetErrorMode(mode: u32) -> u32;
    }
    const SEM_FAILCRITICALERRORS: u32 = 1;
    const SEM_NOGPFAULTERRORBOX: u32 = 2;
    if std::env::var_os("BHF_CORE_DUMPS").is_none_or(|dumps| dumps == "0") {
        // SAFETY: they read and set a number of this process.
        unsafe { SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    }
}

/// A child with what it starts, killed together. On Unix they are its process
/// group ([`isolate_process_group`]), and this does nothing. On Windows they are a
/// job, whose processes are killed when this drops, and at the latest when bhf
/// ends, however it ends.
#[must_use]
#[derive(Debug)]
pub struct Tree {
    #[cfg(windows)]
    _job: Option<crate::job::Job>,
}

/// The [`Tree`] of `child`, which has just been started.
pub fn tree_of(child: &Child) -> Tree {
    #[cfg(not(windows))]
    let _ = child;
    Tree {
        #[cfg(windows)]
        _job: crate::job::Job::of(child, crate::job::Left::Killed),
    }
}

/// [`tree_of`] a command that is no harness: what it left running when it ended goes
/// on. A compiler starts servers that other builds use, too.
pub fn tree_of_command(child: &Child) -> Tree {
    #[cfg(not(windows))]
    let _ = child;
    Tree {
        #[cfg(windows)]
        _job: crate::job::Job::of(child, crate::job::Left::Running),
    }
}

/// SIGKILL `child`'s process group (it must have been started with
/// [`isolate_process_group`]), then the child itself. On Windows, kill its
/// [`Tree`].
#[cfg(unix)]
pub fn kill_process_group(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        // SAFETY: a negative pid names the process group led by `pid`.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

#[cfg(not(unix))]
pub fn kill_process_group(child: &mut Child) {
    #[cfg(windows)]
    crate::job::terminate_job_of(child);
    let _ = child.kill();
}

/// Kills a child's process group when dropped, and while it lives, when bhf
/// is ended by SIGINT, SIGTERM or SIGHUP.
///
/// A child started with [`isolate_process_group`] does not get the terminal's
/// Ctrl-C, and `PR_SET_PDEATHSIG` ends only the child itself, so without the
/// guard an interrupted bhf would leave whatever a launcher harness started
/// running (see [`crate::interrupt`], which covers at most
/// [`crate::interrupt::SLOTS`] groups at once; a guard taken beyond that still
/// kills its group when dropped).
///
/// Wait for the child with [`ProcessGroupGuard::wait_then_kill`]: it kills the
/// group before the child is reaped, while the child's pid (the group's id)
/// cannot have been given to another process, and then stops guarding it, so
/// neither the drop nor the signal handler can later kill a group that reused
/// the id.
#[derive(Debug)]
pub struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: i32,
    #[cfg(unix)]
    slot: Option<usize>,
    #[cfg(not(unix))]
    _tree: Tree,
}

/// How often [`ProcessGroupGuard::wait_then_kill_unless`] asks its watchdog.
const WATCH_INTERVAL: Duration = Duration::from_millis(10);

/// How a guarded run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The child exited on its own.
    Exited,
    /// It was still running at the timeout and was killed.
    TimedOut,
    /// The caller's watchdog asked for it to be killed.
    Stopped,
}

/// Guard `child`'s process group (it must have been started with
/// [`isolate_process_group`]); see [`ProcessGroupGuard`].
#[cfg(unix)]
pub fn guard_process_group(child: &Child) -> ProcessGroupGuard {
    let pgid = i32::try_from(child.id()).unwrap_or(0);
    let slot = (pgid > 0)
        .then(|| crate::interrupt::hold_group(pgid))
        .flatten();
    ProcessGroupGuard { pgid, slot }
}

#[cfg(not(unix))]
pub fn guard_process_group(child: &Child) -> ProcessGroupGuard {
    ProcessGroupGuard {
        _tree: tree_of(child),
    }
}

impl ProcessGroupGuard {
    /// Wait for the guarded `child` (the group's leader) until `timeout` has
    /// passed, then SIGKILL its whole process group (whatever it left
    /// running, or all of it on a timeout) and stop guarding the group.
    /// Returns its exit status (`None` when it could not be read) and whether
    /// it was killed for running too long, as [`wait_with_timeout`] does.
    ///
    /// On Linux the child is waited for without being reaped
    /// (`waitid(WNOWAIT)`), so the group is killed while its id is still
    /// held; elsewhere it is killed right after the child is reaped.
    #[cfg(unix)]
    pub fn wait_then_kill(
        &mut self,
        child: &mut Child,
        timeout: Duration,
    ) -> std::io::Result<(Option<ExitStatus>, bool)> {
        let timed_out = !leader_exits_within(child, timeout)?;
        self.kill_and_release();
        if timed_out {
            let _ = child.kill();
            return Ok((child.wait().ok(), true));
        }
        child.wait().map(|status| (Some(status), false))
    }

    #[cfg(not(unix))]
    pub fn wait_then_kill(
        &mut self,
        child: &mut Child,
        timeout: Duration,
    ) -> std::io::Result<(Option<ExitStatus>, bool)> {
        let ended = wait_with_timeout(child, timeout)?;
        kill_process_group(child);
        Ok(ended)
    }

    /// [`Self::wait_then_kill`], also ending the run early when `stop`, asked
    /// with the child's pid every [`WATCH_INTERVAL`] while it runs, says so (a
    /// memory watchdog). Returns how the run ended.
    #[cfg(unix)]
    pub fn wait_then_kill_unless(
        &mut self,
        child: &mut Child,
        timeout: Duration,
        stop: impl FnMut(u32) -> bool,
    ) -> std::io::Result<(Option<ExitStatus>, Ended)> {
        self.wait_watched(child, timeout, WATCH_INTERVAL, stop)
    }

    #[cfg(unix)]
    fn wait_watched(
        &mut self,
        child: &mut Child,
        timeout: Duration,
        every: Duration,
        stop: impl FnMut(u32) -> bool,
    ) -> std::io::Result<(Option<ExitStatus>, Ended)> {
        let ended = watch(child, timeout, every, stop)?;
        let (status, still_ran) = self.wait_then_kill(child, Duration::ZERO)?;
        let ended = match ended {
            Ended::TimedOut if !still_ran => Ended::Exited,
            ended => ended,
        };
        Ok((status, ended))
    }

    /// [`Self::wait_then_kill`], also ending the run early when `stop` says so.
    /// It is asked once more when the child has exited: the id is still the
    /// child's then, and Windows still tells how large it was.
    #[cfg(not(unix))]
    pub fn wait_then_kill_unless(
        &mut self,
        child: &mut Child,
        timeout: Duration,
        mut stop: impl FnMut(u32) -> bool,
    ) -> std::io::Result<(Option<ExitStatus>, Ended)> {
        let deadline = deadline_in(timeout);
        loop {
            let look = WATCH_INTERVAL.min(time_left(deadline));
            let exited = wait_exit_within(child, look)?.is_some();
            let ended = if stop(child.id()) {
                Ended::Stopped
            } else if exited {
                Ended::Exited
            } else if time_left(deadline).is_zero() {
                Ended::TimedOut
            } else {
                continue;
            };
            kill_process_group(child);
            return Ok((child.wait().ok(), ended));
        }
    }

    /// SIGKILL the group (once), then take it out of the signal handler's
    /// slots.
    #[cfg(unix)]
    fn kill_and_release(&mut self) {
        if self.pgid > 0 {
            // SAFETY: a negative pid names the process group led by `pgid`.
            unsafe {
                libc::kill(-self.pgid, libc::SIGKILL);
            }
        }
        self.pgid = 0;
        if let Some(slot) = self.slot.take() {
            crate::interrupt::release_group(slot);
        }
    }
}

/// Whether `child` has exited. On Linux it is left unreaped (a zombie still
/// holds its pid); elsewhere it is reaped.
#[cfg(target_os = "linux")]
fn leader_exited(child: &mut Child) -> std::io::Result<bool> {
    let pid: libc::id_t = child.id();
    // SAFETY: waitid writes only into `info`, a zeroed siginfo_t it owns.
    let (rc, info) = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let rc = libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        );
        (rc, info)
    };
    if rc != 0 {
        // Already reaped, or waitid is unavailable: fall back to reaping.
        return Ok(child.try_wait()?.is_some());
    }
    // SAFETY: waitid filled `info` (si_pid stays 0 when nothing exited).
    Ok(unsafe { info.si_pid() } != 0)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn leader_exited(child: &mut Child) -> std::io::Result<bool> {
    Ok(child.try_wait()?.is_some())
}

#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_and_release();
    }
}

/// Wait for `child` until `timeout` has passed, then kill its process group.
/// Returns its exit status (`None` when it could not be read) and whether it
/// was killed for running too long.
pub fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> std::io::Result<(Option<ExitStatus>, bool)> {
    if let Some(status) = wait_exit_within(child, timeout)? {
        return Ok((Some(status), false));
    }
    kill_process_group(child);
    Ok((child.wait().ok(), true))
}

/// Wait at most `timeout` for `child` to exit: its exit status, or `None` if
/// it is still running. The wait blocks on the process itself (a pidfd on
/// Linux, the process handle on Windows), so the caller wakes when the child
/// exits rather than on the next tick of a sleep loop. A sleep tick costs
/// every execution its length, and on a loaded machine each wakeup also waits
/// for a CPU. Elsewhere this falls back to a short, growing poll.
pub fn wait_exit_within(
    child: &mut Child,
    timeout: Duration,
) -> std::io::Result<Option<ExitStatus>> {
    wait_until(child, timeout, Child::try_wait)
}

/// Wait at most `timeout` for `child` to exit, as [`wait_exit_within`] does:
/// whether it has. See [`leader_exited`] for whether it is reaped.
#[cfg(unix)]
fn leader_exits_within(child: &mut Child, timeout: Duration) -> std::io::Result<bool> {
    wait_until(child, timeout, |child| {
        Ok(leader_exited(child)?.then_some(()))
    })
    .map(|exited| exited.is_some())
}

/// Wait until `child` has exited, `timeout` has passed, or `stop`, asked with the
/// child's pid at least once in each `every`, says to: which of them it was. It is
/// left as it is.
#[cfg(unix)]
fn watch(
    child: &mut Child,
    timeout: Duration,
    every: Duration,
    mut stop: impl FnMut(u32) -> bool,
) -> std::io::Result<Ended> {
    let deadline = deadline_in(timeout);
    while !leader_exits_within(child, every.min(time_left(deadline)))? {
        if stop(child.id()) {
            return Ok(Ended::Stopped);
        }
        if time_left(deadline).is_zero() {
            return Ok(Ended::TimedOut);
        }
    }
    Ok(Ended::Exited)
}

/// Wait at most `timeout` for `child`, the leader of its own process group, and
/// return the resources it used. `None` when it was still running: its group is
/// killed then, as it is once `stop`, asked with its pid while it runs, says so.
/// What such a child had used by then is returned. The child is reaped with
/// `wait4`, which std does not see, so its handle is not given back.
#[cfg(target_os = "linux")]
pub fn wait_for_usage(
    mut child: Child,
    timeout: Duration,
    stop: impl FnMut(u32) -> bool,
) -> std::io::Result<Option<libc::rusage>> {
    let ended = watch(&mut child, timeout, WATCH_INTERVAL, stop);
    if !matches!(ended, Ok(Ended::Exited)) {
        kill_process_group(&mut child);
    }
    let usage = reap_with_usage(&child)?;
    Ok((ended? != Ended::TimedOut).then_some(usage))
}

/// Reap `child`, waiting for it to end, and return the resources it used.
#[cfg(target_os = "linux")]
fn reap_with_usage(child: &Child) -> std::io::Result<libc::rusage> {
    let pid = libc::pid_t::try_from(child.id()).map_err(std::io::Error::other)?;
    loop {
        // SAFETY: wait4 writes only into `status` and `usage`, both owned here.
        let (reaped, usage) = unsafe {
            let mut status: libc::c_int = 0;
            let mut usage: libc::rusage = std::mem::zeroed();
            (libc::wait4(pid, &mut status, 0, &mut usage), usage)
        };
        if reaped == pid {
            return Ok(usage);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Ask `ended` about `child` now and once it has exited or `timeout` has
/// passed, and return the last answer.
fn wait_until<T>(
    child: &mut Child,
    timeout: Duration,
    mut ended: impl FnMut(&mut Child) -> std::io::Result<Option<T>>,
) -> std::io::Result<Option<T>> {
    if let Some(end) = ended(child)? {
        return Ok(Some(end));
    }
    if timeout.is_zero() {
        return Ok(None);
    }
    let deadline = deadline_in(timeout);
    match block_until_exit(child, deadline) {
        Some(_) => ended(child),
        None => poll_until(child, deadline, ended),
    }
}

/// `timeout` from now. One too long for the clock ([`Duration::MAX`] stands for
/// no timeout) is a year.
fn deadline_in(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 60 * 60))
}

fn time_left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Milliseconds left until `deadline`, rounded up so a sub-millisecond
/// remainder still waits, and capped at `max`. Only the blocking waits use it.
#[cfg(any(target_os = "linux", windows))]
fn millis_until(deadline: Instant, max: u32) -> u32 {
    let left = time_left(deadline).as_nanos();
    left.div_ceil(1_000_000).min(u128::from(max)) as u32
}

/// Block until `child` exits (`Some(true)`) or `deadline` passes
/// (`Some(false)`); `None` when the platform offers no such wait.
#[cfg(target_os = "linux")]
fn block_until_exit(child: &Child, deadline: Instant) -> Option<bool> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let pid = libc::pid_t::try_from(child.id()).ok()?;
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1. The
    // child is not reaped yet, so `pid` still names it.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let fd = i32::try_from(fd).ok().filter(|fd| *fd >= 0)?;
    // SAFETY: the kernel just returned this fd and nothing else owns it.
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
    loop {
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = millis_until(deadline, i32::MAX as u32) as i32;
        // SAFETY: `pfd` is a valid pollfd for the duration of the call.
        match unsafe { libc::poll(&mut pfd, 1, millis) } {
            ready if ready > 0 => return Some(true),
            0 if Instant::now() >= deadline => return Some(false),
            0 => {}
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
}

#[cfg(windows)]
fn block_until_exit(child: &Child, deadline: Instant) -> Option<bool> {
    use std::os::windows::io::AsRawHandle;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x102;
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
    }
    loop {
        // Stay below INFINITE (u32::MAX); a longer wait loops.
        let millis = millis_until(deadline, u32::MAX - 1);
        // SAFETY: the handle is the live process handle `child` owns.
        match unsafe { WaitForSingleObject(child.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => return Some(true),
            WAIT_TIMEOUT if Instant::now() >= deadline => return Some(false),
            WAIT_TIMEOUT => {}
            _ => return None,
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn block_until_exit(_child: &Child, _deadline: Instant) -> Option<bool> {
    None
}

/// The fallback wait: ask, sleeping 0.1 ms at first and at most 5 ms.
fn poll_until<T>(
    child: &mut Child,
    deadline: Instant,
    mut ended: impl FnMut(&mut Child) -> std::io::Result<Option<T>>,
) -> std::io::Result<Option<T>> {
    let mut nap = Duration::from_micros(100);
    loop {
        if let Some(end) = ended(child)? {
            return Ok(Some(end));
        }
        let left = time_left(deadline);
        if left.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(nap.min(left));
        nap = (nap * 2).min(Duration::from_millis(5));
    }
}

/// poll(2). A signal that asks bhf to stop once it is through
/// ([`crate::interrupt`]) does not end the wait: it starts over then, as such a
/// signal comes once or twice.
#[cfg(unix)]
pub fn poll(fds: &mut [libc::pollfd], millis: i32) -> i32 {
    loop {
        // SAFETY: initialized pollfds, and their number, for the duration of
        // the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
        if ready >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return ready;
        }
    }
}

/// The result of `handle`, waiting at most `grace` for it; a thread still
/// running after that (a descendant of a killed child holds its pipe) is left
/// to finish on its own.
///
/// A thread draining the pipe of a child that just exited finishes within
/// microseconds, so the wait starts by yielding and sleeps 50 µs at first
/// (at most 5 ms): a caller that joins after every execution is not held up.
pub fn join_bounded<T>(handle: JoinHandle<T>, grace: Duration) -> Option<T> {
    let deadline = Instant::now() + grace;
    let mut yields = 0;
    let mut nap = Duration::from_micros(50);
    while !handle.is_finished() {
        if yields < 8 {
            yields += 1;
            std::thread::yield_now();
            continue;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        std::thread::sleep(nap.min(deadline - now));
        nap = (nap * 2).min(Duration::from_millis(5));
    }
    handle.join().ok()
}

/// Write `bytes` to `child`'s stdin on a thread, then close the pipe so the
/// child sees end of input. Returns `None` when the child has no piped stdin.
///
/// Writing on a thread keeps the caller's timeout running: a child that never
/// reads an input larger than the pipe buffer would otherwise block the write,
/// and with it the wait, forever. A `BrokenPipe` is not an error (the child
/// exited, or was killed, before it read everything; its exit status is the
/// result). Rust ignores SIGPIPE, so such a write fails instead of killing the
/// caller. A descendant that left the child's process group and still holds
/// the pipe's read end can keep the write blocked; join the handle with
/// [`join_bounded`], which leaves such a thread to finish on its own.
pub fn feed_stdin(child: &mut Child, bytes: Vec<u8>) -> Option<JoinHandle<std::io::Result<()>>> {
    use std::io::Write;
    let mut stdin = child.stdin.take()?;
    Some(std::thread::spawn(move || {
        let written = stdin.write_all(&bytes).and_then(|()| stdin.flush());
        drop(stdin);
        match written {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        }
    }))
}

/// The blocking wait on every platform: an exited child's status comes back,
/// and a running one is reported as running once the timeout passes.
#[cfg(all(test, any(unix, windows)))]
mod wait_tests {
    use super::*;

    fn shell(unix: &str, windows: &str) -> Child {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd");
            command.args(["/c", windows]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", unix]);
            command
        };
        command.spawn().unwrap()
    }

    #[test]
    fn an_exiting_child_is_waited_for_and_a_running_one_times_out() {
        let mut quick = shell("exit 3", "exit 3");
        let status = wait_exit_within(&mut quick, Duration::from_secs(10)).unwrap();
        assert_eq!(status.and_then(|status| status.code()), Some(3));

        let mut slow = shell(
            "exec sleep 30",
            r"%SystemRoot%\System32\ping.exe -n 30 127.0.0.1 > nul",
        );
        let started = Instant::now();
        let status = wait_exit_within(&mut slow, Duration::from_millis(300)).unwrap();
        let waited = started.elapsed();
        assert!(status.is_none(), "still running");
        assert!(waited >= Duration::from_millis(300), "{waited:?}");
        assert!(waited < Duration::from_secs(10), "{waited:?}");
        let _ = slow.kill();
        let _ = slow.wait();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Stdio;

    /// How often this thread has given up its CPU to wait for something.
    #[cfg(target_os = "linux")]
    fn voluntary_switches() -> libc::c_long {
        // SAFETY: `usage` is a valid out-pointer for the duration of the call.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut usage) },
            0
        );
        usage.ru_nvcsw
    }

    /// Reads `pipe` to its end, which comes when every process holding it is
    /// gone.
    fn read_to_end(mut pipe: impl std::io::Read + Send + 'static) -> JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        })
    }

    /// A launcher whose own child keeps running: the timeout kills both, so
    /// the pipe they share ends.
    #[test]
    fn a_timeout_kills_the_whole_process_group() {
        let started = Instant::now();
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 30 & sleep 30; echo done"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let stdout = read_to_end(child.stdout.take().unwrap());
        let (status, timed_out) =
            wait_with_timeout(&mut child, Duration::from_millis(300)).unwrap();
        assert!(timed_out);
        assert!(status.is_some_and(|status| !status.success()));
        let output = join_bounded(stdout, DRAIN_GRACE);
        assert_eq!(output.as_deref(), Some(&b""[..]), "the group was killed");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// A harness dumps no core, unless the operator says what it does.
    #[test]
    fn a_harness_is_told_not_to_dump_core() {
        let told = |operator: Option<&std::ffi::OsStr>| {
            let mut command = Command::new("true");
            dump_no_core_unless(&mut command, operator);
            let told = command
                .get_envs()
                .find(|(name, _)| *name == "BHF_CORE_DUMPS")
                .and_then(|(_, value)| value.map(ToOwned::to_owned));
            told
        };
        assert_eq!(told(None).as_deref(), Some("0".as_ref()));
        // The harness inherits it.
        assert_eq!(told(Some("1".as_ref())), None);
        assert_eq!(told(Some("0".as_ref())), None);
    }

    /// Waiting blocks until the child exits instead of waking on a sleep tick:
    /// the waiting thread switches out about once, however long the child runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_wait_blocks_until_the_child_exits() {
        let mut child = Command::new("sh")
            .args(["-c", "sleep 0.4"])
            .spawn()
            .unwrap();
        let before = voluntary_switches();
        let (status, timed_out) = wait_with_timeout(&mut child, Duration::from_secs(10)).unwrap();
        let woke = voluntary_switches() - before;
        assert!(!timed_out);
        assert!(status.is_some_and(|status| status.success()));
        assert!(woke <= 4, "a 400 ms child took {woke} wakeups to wait for");
    }

    /// Waiting through the guard blocks too.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_guarded_wait_blocks_until_the_child_exits() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 0.4"]);
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let mut group = guard_process_group(&child);
        let before = voluntary_switches();
        let (status, timed_out) = group
            .wait_then_kill(&mut child, Duration::from_secs(10))
            .unwrap();
        let woke = voluntary_switches() - before;
        assert!(!timed_out);
        assert!(status.is_some_and(|status| status.success()));
        assert!(woke <= 4, "a 400 ms child took {woke} wakeups to wait for");
    }

    /// A watched wait ends when the child exits, not when the watchdog is next
    /// asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_watched_wait_ends_when_the_child_exits() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 0.2; exit 5"]);
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let mut group = guard_process_group(&child);
        let started = Instant::now();
        let (status, ended) = group
            .wait_watched(
                &mut child,
                Duration::from_secs(40),
                Duration::from_secs(20),
                |_| false,
            )
            .unwrap();
        assert_eq!(ended, Ended::Exited);
        assert_eq!(status.and_then(|status| status.code()), Some(5));
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{:?}",
            started.elapsed()
        );
    }

    /// The watchdog is asked while the child runs, and its word ends the run.
    #[test]
    fn a_watchdog_stops_a_run() {
        let mut command = Command::new("sh");
        command.args(["-c", "exec sleep 30"]);
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let pid = child.id();
        let mut group = guard_process_group(&child);
        let mut asked = 0;
        let started = Instant::now();
        let (status, ended) = group
            .wait_then_kill_unless(&mut child, Duration::from_secs(20), |asked_about| {
                assert_eq!(asked_about, pid);
                asked += 1;
                asked == 3
            })
            .unwrap();
        assert_eq!(ended, Ended::Stopped);
        assert!(status.is_some_and(|status| !status.success()));
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    /// A child's resource usage comes back once it has exited, or the caller has
    /// stopped it; a child that outlives the timeout is killed with its group and has
    /// none.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_childs_usage_is_read_when_it_ends() {
        let group = |script: &str| {
            let mut command = Command::new("sh");
            command.args(["-c", script]).stdout(Stdio::null());
            isolate_process_group(&mut command);
            command.spawn().unwrap()
        };
        // Page faults, unlike the peak memory, are the child's alone: the
        // kernel starts a child's peak at its parent's size.
        let child = group("i=0; while [ $i -lt 20000 ]; do i=$((i + 1)); done");
        let usage = wait_for_usage(child, Duration::from_secs(20), |_| false)
            .unwrap()
            .expect("it exited");
        assert!(usage.ru_maxrss > 0 && usage.ru_minflt > 0);

        let started = Instant::now();
        let child = group("sleep 30 & sleep 30");
        assert!(wait_for_usage(child, Duration::from_millis(200), |_| false)
            .unwrap()
            .is_none());
        let child = group("sleep 30 & sleep 30");
        let mut asked = 0;
        let usage = wait_for_usage(child, Duration::from_secs(20), |_| {
            asked += 1;
            asked == 3
        })
        .unwrap();
        assert!(usage.is_some_and(|usage| usage.ru_minflt > 0));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// A child that outlives the timeout is still killed at it.
    #[test]
    fn a_wait_still_times_out_a_child_that_keeps_running() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30"]);
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let started = Instant::now();
        let (_, timed_out) = wait_with_timeout(&mut child, Duration::from_millis(400)).unwrap();
        let waited = started.elapsed();
        assert!(timed_out);
        assert!(waited >= Duration::from_millis(400), "{waited:?}");
        assert!(waited < Duration::from_secs(10), "{waited:?}");
    }

    #[test]
    fn core_dumps_are_off_for_an_emulated_child() {
        let mut command = Command::new("sh");
        command.args(["-c", "ulimit -c"]).stdout(Stdio::piped());
        disable_core_dumps(&mut command);
        let output = command.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "0");
    }

    #[test]
    fn a_bounded_join_gives_up_on_a_thread_that_does_not_finish() {
        let (_keep, wait) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        assert_eq!(join_bounded(handle, Duration::from_millis(50)), None);
    }

    /// A child that never reads an input larger than the pipe buffer is still
    /// killed at the timeout, and the writer thread ends once it is.
    #[test]
    fn a_child_that_ignores_its_input_still_times_out() {
        let started = Instant::now();
        let mut command = Command::new("sh");
        command
            .args(["-c", "exec sleep 30"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let writer = feed_stdin(&mut child, vec![0u8; 1 << 20]).expect("a piped stdin");
        let (_, timed_out) = wait_with_timeout(&mut child, Duration::from_millis(300)).unwrap();
        assert!(timed_out);
        assert!(matches!(join_bounded(writer, DRAIN_GRACE), Some(Ok(()))));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// Every fed byte reaches the child, and the pipe is closed after them so
    /// the child sees the end of its input.
    #[test]
    fn fed_input_reaches_the_child_and_is_closed() {
        // Removed when this scope ends.
        let dir_tmp = tempfile::Builder::new()
            .prefix("bhf-")
            .tempdir()
            .expect("create test dir");
        let dir = dir_tmp.path().join(format!(
            "bhf-feed-stdin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");
        let bytes: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
        let mut command = Command::new("sh");
        command
            .args(["-c", "cat > \"$0\""])
            .arg(&out)
            .stdin(Stdio::piped());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let writer = feed_stdin(&mut child, bytes.clone()).expect("a piped stdin");
        let (status, timed_out) = wait_with_timeout(&mut child, Duration::from_secs(20)).unwrap();
        assert!(!timed_out);
        assert!(status.is_some_and(|status| status.success()));
        assert!(matches!(join_bounded(writer, DRAIN_GRACE), Some(Ok(()))));
        assert_eq!(std::fs::read(&out).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&dir);

        let mut command = Command::new("true");
        command.stdin(Stdio::null());
        let mut child = command.spawn().unwrap();
        assert!(feed_stdin(&mut child, b"x".to_vec()).is_none());
        let _ = child.wait();
    }

    /// Whether `pid` has ended: gone, or a zombie nobody has reaped yet.
    #[cfg(target_os = "linux")]
    fn ended(pid: &str) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    /// Dropping the guard kills what the child started, too.
    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_the_guard_kills_the_group() {
        use std::io::BufRead;
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(Stdio::piped());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let guard = guard_process_group(&child);
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let background = line.trim().to_owned();
        assert!(!background.is_empty());
        assert!(!ended(&background), "the background sleep runs");
        drop(guard);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ended(&background) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let gone = ended(&background);
        if !gone {
            let _ = Command::new("kill").args(["-9", &background]).status();
        }
        let _ = child.wait();
        assert!(gone, "process {background} outlived the guard");
    }

    /// Waiting through the guard kills what the child left running as soon as
    /// the child exits, before the child is reaped and its pid (the group's
    /// id) can go to another process, and then lets the group go: neither the
    /// drop nor the signal handler kills that id again.
    #[cfg(target_os = "linux")]
    #[test]
    fn waiting_through_the_guard_kills_the_group_and_releases_it() {
        use std::io::BufRead;
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 30 & echo $!"])
            .stdout(Stdio::piped());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let pgid = i32::try_from(child.id()).unwrap();
        let mut guard = guard_process_group(&child);
        assert!(crate::interrupt::holds_group(pgid));
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let background = line.trim().to_owned();
        assert!(!background.is_empty());

        let (status, timed_out) = guard
            .wait_then_kill(&mut child, Duration::from_secs(10))
            .unwrap();
        assert!(!timed_out);
        assert!(status.is_some_and(|status| status.success()));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ended(&background) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let gone = ended(&background);
        if !gone {
            let _ = Command::new("kill").args(["-9", &background]).status();
        }
        assert!(gone, "process {background} outlived the wait");
        assert!(
            !crate::interrupt::holds_group(pgid),
            "a signal no longer kills group {pgid}"
        );
        assert_eq!(guard.pgid, 0, "the drop no longer kills group {pgid}");
    }

    /// A child that outlives the timeout is killed with its group, through
    /// the guard too.
    #[cfg(target_os = "linux")]
    #[test]
    fn waiting_through_the_guard_still_times_out() {
        let started = Instant::now();
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 30 & sleep 30"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        isolate_process_group(&mut command);
        let mut child = command.spawn().unwrap();
        let stdout = read_to_end(child.stdout.take().unwrap());
        let mut guard = guard_process_group(&child);
        let (status, timed_out) = guard
            .wait_then_kill(&mut child, Duration::from_millis(300))
            .unwrap();
        assert!(timed_out);
        assert!(status.is_some_and(|status| !status.success()));
        assert_eq!(
            join_bounded(stdout, DRAIN_GRACE).as_deref(),
            Some(&b""[..]),
            "the group was killed"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
