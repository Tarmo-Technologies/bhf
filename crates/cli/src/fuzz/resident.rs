// SPDX-License-Identifier: Apache-2.0
//! The resident size of a running harness, which `--rss-limit-mb` bounds.
//!
//! In a sandbox the process bhf started is `firejail` or `bwrap`, which stays
//! and waits for the harness it started in turn. Its own size says nothing: a
//! harness could grow without end behind it.

/// Whether a process that runs one input after another takes so much more
/// memory than at first that another had better take its place. The same rule as
/// that of bhf's C driver for its own (`bhf_has_grown` in
/// `c_runtime/bhf_driver.c`).
#[derive(Debug, Default)]
pub(super) struct Growth {
    asked: usize,
    first_mb: Option<usize>,
}

impl Growth {
    /// How often it is looked at, in times asked.
    const EVERY: usize = 64;
    /// How much more than twice what it was at first is much.
    const MUCH_MB: usize = 512;

    /// Asked after every input, or every round of them, with what the process
    /// takes `now`.
    pub(super) fn is_much(&mut self, now: impl FnOnce() -> Option<usize>) -> bool {
        self.asked += 1;
        if !self.asked.is_multiple_of(Self::EVERY) {
            return false;
        }
        let Some(now) = now() else {
            return false;
        };
        let first = *self.first_mb.get_or_insert(now);
        now > 2 * first + Self::MUCH_MB
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;

    /// The sandboxes' own processes, by name.
    const SANDBOXES: &[&str] = &["firejail", "bwrap"];

    /// The processes the harness bhf started as `started` runs in: that one and
    /// all below it, without the sandbox's.
    pub(super) fn harness_processes(started: u32) -> Vec<u32> {
        let mut found = vec![started];
        let mut next = 0;
        while next < found.len() {
            for child in children(found[next]) {
                if !found.contains(&child) {
                    found.push(child);
                }
            }
            next += 1;
        }
        found.retain(|pid| {
            !fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|name| SANDBOXES.contains(&name.trim_end()))
        });
        found
    }

    /// The processes `pid` started, by any of its threads, that still run.
    fn children(pid: u32) -> Vec<u32> {
        let mut found = Vec::new();
        let tasks = fs::read_dir(format!("/proc/{pid}/task"));
        for task in tasks.into_iter().flatten().flatten() {
            match fs::read_to_string(task.path().join("children")) {
                Ok(children) => {
                    found.extend(
                        children
                            .split_ascii_whitespace()
                            .flat_map(str::parse::<u32>),
                    );
                }
                // A kernel without the file.
                Err(_) => return children_by_parent(pid),
            }
        }
        found
    }

    fn children_by_parent(parent: u32) -> Vec<u32> {
        let processes = fs::read_dir("/proc").into_iter().flatten().flatten();
        processes
            .filter_map(|process| process.file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| {
                fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                    // After the name, which may hold anything: state, parent.
                    stat.rsplit(')')
                        .next()
                        .and_then(|rest| rest.split_ascii_whitespace().nth(1)?.parse().ok())
                        == Some(parent)
                })
            })
            .collect()
    }

    /// The resident size, in MiB, a `/proc/<pid>/statm` line gives: its second
    /// field, in pages.
    fn statm_resident_mb(statm: &[u8]) -> Option<usize> {
        static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let page_size = *PAGE_SIZE.get_or_init(|| {
            // SAFETY: `sysconf` reads a system constant.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page_size > 0 {
                page_size as usize
            } else {
                4096
            }
        });
        let resident_pages: usize = std::str::from_utf8(statm)
            .ok()?
            .split_ascii_whitespace()
            .nth(1)?
            .parse()
            .ok()?;
        Some(resident_pages.saturating_mul(page_size) / (1024 * 1024))
    }

    /// The `/proc/<pid>/statm` of a harness's processes, held open: a persistent
    /// harness's size is asked for after every input it runs, and each ask is
    /// then one read at the start of a file, with nothing opened or allocated.
    /// procfs writes the file anew for every such read.
    pub(in crate::fuzz) struct ResidentSize(Vec<fs::File>);

    impl ResidentSize {
        /// Of the harness bhf started as the process `started`, which runs by
        /// now: a sandbox starts it a moment after itself.
        pub(in crate::fuzz) fn of(started: u32) -> Option<Self> {
            let files: Vec<fs::File> = harness_processes(started)
                .into_iter()
                .filter_map(|pid| fs::File::open(format!("/proc/{pid}/statm")).ok())
                .collect();
            (!files.is_empty()).then_some(Self(files))
        }

        /// The size now, in MiB, of the largest of its processes; `None` once
        /// they are gone.
        pub(in crate::fuzz) fn mb(&self) -> Option<usize> {
            use std::os::unix::fs::FileExt;
            let size = |file: &fs::File| {
                // Seven numbers of at most twenty digits each.
                let mut statm = [0u8; 160];
                let read = file.read_at(&mut statm, 0).ok()?;
                statm_resident_mb(&statm[..read])
            };
            self.0.iter().filter_map(size).max()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        /// A script named `name` that starts a process and waits for it.
        fn launcher(dir: &std::path::Path, name: &str) -> Child {
            let script = dir.join(name);
            fs::write(&script, "#!/bin/sh\nsleep 30 &\nwait\n").unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            let mut command = Command::new(&script);
            command.stdin(Stdio::null()).stdout(Stdio::null());
            replay_min::process::isolate_process_group(&mut command);
            command.spawn().unwrap()
        }

        fn name_of(pid: u32) -> String {
            fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap()
                .trim_end()
                .to_owned()
        }

        #[test]
        fn a_sandbox_is_no_part_of_the_harness_behind_it() {
            let dir = tempfile::tempdir().unwrap();
            for (name, expected) in [
                ("firejail", vec!["sleep"]),
                ("bwrap", vec!["sleep"]),
                // A launcher of the lane's own is.
                ("main", vec!["main", "sleep"]),
            ] {
                let mut child = launcher(dir.path(), name);
                let until = Instant::now() + Duration::from_secs(10);
                while children(child.id())
                    .iter()
                    .all(|pid| name_of(*pid) != "sleep")
                {
                    assert!(Instant::now() < until, "{name} started nothing");
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert_eq!(children(child.id()), children_by_parent(child.id()));
                let names: Vec<String> = harness_processes(child.id())
                    .into_iter()
                    .map(name_of)
                    .collect();
                assert_eq!(names, expected, "behind {name}");
                assert!(ResidentSize::of(child.id()).unwrap().mb().is_some());
                replay_min::process::kill_process_group(&mut child);
                child.wait().unwrap();
            }
        }

        #[test]
        fn a_process_that_is_gone_has_no_size() {
            let mut child = Command::new("true").spawn().unwrap();
            let size = ResidentSize::of(child.id()).unwrap();
            child.wait().unwrap();
            assert_eq!(size.mb(), None);
            assert!(ResidentSize::of(child.id()).is_none());
        }

        #[test]
        fn the_size_is_statm_s_second_field_in_mebibytes() {
            assert_eq!(statm_resident_mb(b"9 0 8 7 6 5 4"), Some(0));
            // SAFETY: `sysconf` reads a system constant.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            let line = format!("1 {} 0 0 0 0 0", (300 << 20) / page);
            assert_eq!(statm_resident_mb(line.as_bytes()), Some(300));
            assert_eq!(statm_resident_mb(b""), None);
            assert_eq!(statm_resident_mb(b"12"), None);
        }
    }
}

/// Windows says how large a process has been at most, also when it has ended and
/// for as long as somebody holds a handle on it. So an input that gave back what it
/// took is found out, too.
#[cfg(windows)]
mod windows {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    type Handle = *mut std::ffi::c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    /// `PROCESS_MEMORY_COUNTERS`.
    #[repr(C)]
    #[derive(Default)]
    struct MemoryCounters {
        size: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        others: [usize; 6],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn K32GetProcessMemoryInfo(
            process: Handle,
            counters: *mut MemoryCounters,
            size: u32,
        ) -> i32;
    }

    fn opened(pid: u32) -> Option<OwnedHandle> {
        // SAFETY: a new handle, which the value made of it owns.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            (!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle.cast()))
        }
    }

    fn peak_mb(process: &OwnedHandle) -> Option<usize> {
        let size = std::mem::size_of::<MemoryCounters>() as u32;
        let mut counters = MemoryCounters {
            size,
            ..Default::default()
        };
        // SAFETY: writes no more than the counters, whose size it is given.
        let told =
            unsafe { K32GetProcessMemoryInfo(process.as_raw_handle().cast(), &mut counters, size) };
        (told != 0).then_some(counters.peak_working_set / (1024 * 1024))
    }

    /// The processes of a harness, held open: a persistent harness's size is asked
    /// for after every input it runs.
    pub(in crate::fuzz) struct ResidentSize(Vec<OwnedHandle>);

    impl ResidentSize {
        /// Of the harness bhf started as the process `started`, whose handle the
        /// caller holds, with what runs below it by now: a launcher starts the
        /// harness proper, as the `python.exe` of a virtual environment does.
        pub(in crate::fuzz) fn of(started: u32) -> Option<Self> {
            let mut pids = replay_min::job::processes_of(started);
            if !pids.contains(&started) {
                pids.push(started);
            }
            let processes: Vec<_> = pids.into_iter().filter_map(opened).collect();
            (!processes.is_empty()).then_some(Self(processes))
        }

        /// The most that any of them has taken so far, in MiB.
        pub(in crate::fuzz) fn mb(&self) -> Option<usize> {
            self.0.iter().filter_map(peak_mb).max()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::process_rss_mb;
        use super::*;
        use replay_min::process::{tree_of, Tree};
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        use std::process::{Child, Command, Stdio};

        const PART: &str = "BHF_RESIDENT_TEST_PART";
        const TAKES: usize = 200;

        /// Not a test of its own: what the one below starts, takes [`TAKES`] MiB
        /// for a moment and stays until its stdin ends.
        #[test]
        fn part() {
            if std::env::var_os(PART).is_none() {
                return;
            }
            let taken = std::hint::black_box(vec![1u8; TAKES << 20]);
            drop(taken);
            println!("\ntook it");
            std::io::stdout().flush().unwrap();
            let _ = std::io::stdin().read(&mut [0]);
        }

        fn start(program: &std::ffi::OsStr, launches: Option<&std::path::Path>) -> (Child, Tree) {
            let mut command = Command::new(program);
            if let Some(test) = launches {
                command.args(["/d", "/c"]).arg(test);
            }
            let mut child = command
                .args(["--exact", "fuzz::resident::windows::tests::part"])
                .arg("--nocapture")
                .env(PART, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let tree = tree_of(&child);
            let mut stdout = BufReader::new(child.stdout.take().unwrap());
            let mut lines = stdout.by_ref().lines().map_while(Result::ok);
            assert!(lines.any(|line| line == "took it"));
            // It still has something to say when it ends.
            child.stdout = Some(stdout.into_inner());
            (child, tree)
        }

        #[test]
        fn the_most_a_harness_took_is_told_behind_a_launcher_and_when_it_has_ended() {
            let test = std::env::current_exe().unwrap();
            let expected = TAKES..TAKES + 100;
            for (program, launches) in [
                (test.as_os_str(), None),
                ("cmd".as_ref(), Some(test.as_path())),
            ] {
                let (mut child, _tree) = start(program, launches);
                let size = ResidentSize::of(child.id()).unwrap().mb().unwrap();
                assert!(expected.contains(&size), "{program:?}: {size}");
                drop(child.stdin.take());
                child.wait().unwrap();
                // Of the launcher nothing is told but its own size then.
                let size = process_rss_mb(child.id()).unwrap();
                let itself = launches.is_none();
                assert_eq!(expected.contains(&size), itself, "{program:?}: {size}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::ResidentSize;
#[cfg(windows)]
pub(super) use windows::ResidentSize;

/// The resident size, in MiB, of the harness bhf started as the process
/// `started`; on Windows, the most it has been. `None` when nothing tells.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn process_rss_mb(started: u32) -> Option<usize> {
    ResidentSize::of(started)?.mb()
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(super) struct ResidentSize;

#[cfg(not(any(target_os = "linux", windows)))]
impl ResidentSize {
    pub(super) fn of(_started: u32) -> Option<Self> {
        None
    }

    pub(super) fn mb(&self) -> Option<usize> {
        None
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) fn process_rss_mb(_started: u32) -> Option<usize> {
    None
}
