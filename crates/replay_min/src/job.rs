// SPDX-License-Identifier: Apache-2.0

//! A Windows job object: a child process with all that it starts, to look at
//! and to kill together. A job is nested in any that bhf itself runs in.

use std::os::windows::io::AsRawHandle;
use std::process::Child;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

type Handle = *mut core::ffi::c_void;
const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
#[derive(Default)]
struct BasicLimit {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimit {
    basic: BasicLimit,
    io_counters: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

/// How many processes of a job [`processes_of`] names.
const MOST_PROCESSES: usize = 64;

#[repr(C)]
struct ProcessIds {
    in_job: u32,
    listed: u32,
    ids: [usize; MOST_PROCESSES],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *mut core::ffi::c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        class: i32,
        info: *mut core::ffi::c_void,
        length: u32,
    ) -> i32;
    fn QueryInformationJobObject(
        job: Handle,
        class: i32,
        info: *mut core::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
}

/// The job that [`hold_all`] made, and 0 when Windows refused one.
static ALL: OnceLock<usize> = OnceLock::new();

/// Put this process in a job, with all that is started from now on, by whatever
/// part of bhf, and below that.
pub(crate) fn hold_all() {
    ALL.get_or_init(|| {
        // SAFETY: plain Win32 calls; the handle stays open for as long as this
        // process runs.
        unsafe {
            let job = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if !job.is_null() {
                AssignProcessToJobObject(job, GetCurrentProcess());
            }
            job as usize
        }
    });
}

/// End this process and all that [`hold_all`] holds. Returns only when Windows
/// refused the job, with the harnesses killed.
pub(crate) fn end_all(exit_code: u32) {
    if let Some(&job) = ALL.get().filter(|&&job| job != 0) {
        // SAFETY: the handle is never closed.
        unsafe { TerminateJobObject(job as Handle, exit_code) };
    }
    terminate_all();
}

/// A job alive in this process: the child it was made for, and its handle, which
/// is open for as long as this is in [`LIVE`].
struct Live {
    child: u32,
    job: usize,
}

static LIVE: Mutex<Vec<Live>> = Mutex::new(Vec::new());

fn live() -> MutexGuard<'static, Vec<Live>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kill the processes of every job there is.
pub fn terminate_all() {
    for live in live().iter() {
        // SAFETY: the handle is open, see [`Live`].
        unsafe { TerminateJobObject(live.job as Handle, 1) };
    }
}

/// Kill `child`, whose handle the caller holds, with all that it started, if it
/// is in a job.
pub(crate) fn terminate_job_of(child: &Child) {
    for live in live().iter().filter(|live| live.child == child.id()) {
        // SAFETY: the handle is open, see [`Live`].
        unsafe { TerminateJobObject(live.job as Handle, 1) };
    }
}

/// The processes that run in the job of the child `child`, which may have ended
/// itself; that one alone when it is in none.
pub fn processes_of(child: u32) -> Vec<u32> {
    let live = live();
    let Some(job) = live.iter().find(|live| live.child == child) else {
        return vec![child];
    };
    let mut list = ProcessIds {
        in_job: 0,
        listed: 0,
        ids: [0; MOST_PROCESSES],
    };
    // SAFETY: the handle is open, see [`Live`], and the call writes no more than
    // the list it is given the size of. With more processes than fit it fails,
    // and has listed those that do.
    unsafe {
        QueryInformationJobObject(
            job.job as Handle,
            JOB_OBJECT_BASIC_PROCESS_ID_LIST,
            (&mut list as *mut ProcessIds).cast(),
            std::mem::size_of::<ProcessIds>() as u32,
            core::ptr::null_mut(),
        );
    }
    let listed = (list.listed as usize).min(MOST_PROCESSES);
    list.ids[..listed].iter().map(|&id| id as u32).collect()
}

/// What becomes of the processes of a job that is let go of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// They are killed. bhf lets go of a job when it ends, however it ends.
    Killed,
    /// They go on: a compiler leaves a server behind that others use, too.
    Running,
}

/// A job, let go of when this drops.
#[derive(Debug)]
pub struct Job(usize);

impl Job {
    /// A job with `child`, which has just been started, and all that it starts
    /// from now on. `None` when Windows refuses one.
    pub fn of(child: &Child, left: Left) -> Option<Self> {
        // SAFETY: plain Win32 calls on a handle this function owns, and on the
        // process handle that `child` does; the limits outlive the call that
        // reads them.
        unsafe {
            let handle = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if handle.is_null() {
                return None;
            }
            live().push(Live {
                child: child.id(),
                job: handle as usize,
            });
            let job = Self(handle as usize);
            let mut limit = ExtendedLimit::default();
            if left == Left::Killed {
                limit.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            }
            let set = SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&mut limit as *mut ExtendedLimit).cast(),
                std::mem::size_of::<ExtendedLimit>() as u32,
            );
            let took =
                set != 0 && AssignProcessToJobObject(handle, child.as_raw_handle().cast()) != 0;
            took.then_some(job)
        }
    }

    pub fn terminate(&self) {
        // SAFETY: the handle is this job's own.
        unsafe { TerminateJobObject(self.0 as Handle, 1) };
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let mut live = live();
        live.retain(|live| live.job != self.0);
        // SAFETY: closes the handle this value owns, which is out of LIVE.
        unsafe { CloseHandle(self.0 as Handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{output_within, Keep};
    use crate::process::{guard_process_group, kill_process_group, tree_of, Ended};
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_TERMINATE: u32 = 0x0001;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    }

    /// A process that a child of this one started, which runs for minutes.
    struct Below(OwnedHandle);

    impl Below {
        fn ended_within(&self, time: Duration) -> bool {
            // SAFETY: waits on a handle this value owns.
            let waited = unsafe {
                WaitForSingleObject(self.0.as_raw_handle().cast(), time.as_millis() as u32)
            };
            waited == 0
        }
    }

    impl Drop for Below {
        fn drop(&mut self) {
            // SAFETY: ends a process this value has the handle of.
            unsafe { TerminateProcess(self.0.as_raw_handle().cast(), 1) };
        }
    }

    fn start(line: &str) -> Child {
        let mut command = Command::new("cmd");
        command
            .args(["/d", "/c", line])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.spawn().unwrap()
    }

    /// The process below the child `child`, once it runs.
    fn below(child: u32) -> Below {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let others = processes_of(child);
            if let Some(&pid) = others.iter().find(|&&pid| pid != child) {
                // SAFETY: a new handle, which the value made of it owns.
                unsafe {
                    let handle = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, 0, pid);
                    assert!(!handle.is_null(), "{:?}", std::io::Error::last_os_error());
                    return Below(OwnedHandle::from_raw_handle(handle.cast()));
                }
            }
            assert!(Instant::now() < deadline, "{others:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    const SOON: Duration = Duration::from_secs(10);
    const WAITS: &str = "ping -n 300 127.0.0.1";

    #[test]
    fn a_child_is_killed_with_what_it_started() {
        let mut child = start(WAITS);
        let _tree = tree_of(&child);
        let below = below(child.id());
        kill_process_group(&mut child);
        assert!(below.ended_within(SOON));
        child.wait().unwrap();
        assert_eq!(processes_of(child.id()), Vec::<u32>::new());
    }

    /// The wait ends with the child, and what it left behind is killed then.
    #[test]
    fn what_a_child_leaves_running_is_killed_when_it_has_ended() {
        let mut child = start(&format!("start /b {WAITS}"));
        let mut group = guard_process_group(&child);
        let below = below(child.id());
        let (status, ended) = group
            .wait_then_kill_unless(&mut child, SOON, |_| false)
            .unwrap();
        assert_eq!((status.unwrap().code(), ended), (Some(0), Ended::Exited));
        assert!(below.ended_within(SOON));
    }

    #[test]
    fn a_run_ends_when_its_watchdog_says_so() {
        let mut child = start(WAITS);
        let mut group = guard_process_group(&child);
        let below = below(child.id());
        let started = Instant::now();
        let (_, ended) = group
            .wait_then_kill_unless(&mut child, SOON, |_| {
                started.elapsed() > Duration::from_millis(100)
            })
            .unwrap();
        assert_eq!(ended, Ended::Stopped);
        assert!(started.elapsed() < SOON && below.ended_within(SOON));
    }

    #[test]
    fn a_command_that_takes_too_long_is_killed_with_what_it_started() {
        let (tell, told) = std::sync::mpsc::channel();
        let found = std::thread::spawn(move || below(told.recv().unwrap()));
        let child = start(WAITS);
        tell.send(child.id()).unwrap();
        let output = output_within(child, SOON / 5, Keep::Ends(1 << 10), false).unwrap();
        assert!(output.timed_out && found.join().unwrap().ended_within(SOON));
    }

    #[test]
    fn a_job_that_is_let_go_of_takes_its_processes_along_or_not() {
        for left in [Left::Killed, Left::Running] {
            let mut child = start(WAITS);
            let job = Job::of(&child, left).unwrap();
            let below = below(child.id());
            drop(job);
            let time = if left == Left::Killed {
                SOON
            } else {
                SOON / 20
            };
            assert_eq!(below.ended_within(time), left == Left::Killed, "{left:?}");
            drop(below);
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }
}
