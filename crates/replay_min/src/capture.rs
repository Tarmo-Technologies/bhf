// SPDX-License-Identifier: Apache-2.0

//! What a child writes to its pipes, read on threads into buffers the caller
//! can take without waiting for the pipes to end.
//!
//! A pipe ends when the last process that holds its write end closes it, and
//! that need not be the child: a compiler server started by a build keeps the
//! build's stdout and stderr for as long as it lives, and one that runs in a
//! session of its own does not die with the build's process group either. The
//! child's own output is complete once the child has exited and the pipe is
//! empty. That, and a short grace, is what a caller waits for.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::process::{Child, ExitStatus};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::process::{
    guard_process_group, kill_process_group, wait_exit_within, Ended, DRAIN_GRACE,
};

/// How long the pipe of an exited child must have been silent before the
/// process that still holds it is left to itself.
#[cfg(unix)]
const HELPER_GRACE: Duration = Duration::from_millis(250);

/// The line between the two ends of a stream kept with [`Keep::Ends`] when
/// bytes were left out.
const TRUNCATED: &[u8] = b"\n[bhf: subprocess output truncated]\n";

/// How much of a stream to keep. The rest is read and dropped.
#[derive(Debug, Clone, Copy)]
pub enum Keep {
    /// Its first bytes, at most this many.
    Head(usize),
    /// Its first and its last bytes, at most this many in all, with a line in
    /// between that says bytes were left out.
    Ends(usize),
}

/// What was kept of a stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captured {
    pub bytes: Vec<u8>,
    /// Whether bytes were left out.
    pub truncated: bool,
}

/// How a child ended and what it wrote.
#[derive(Debug)]
pub struct ChildOutput {
    pub status: ExitStatus,
    /// Whether it was killed for running too long.
    pub timed_out: bool,
    /// Whether it was killed on the word of the caller of [`output_unless`].
    pub stopped: bool,
    pub stdout: Captured,
    pub stderr: Captured,
}

/// A child's piped stdout or stderr.
#[cfg(unix)]
pub trait ChildPipe: Read + std::os::fd::AsRawFd + Send + 'static {}
#[cfg(unix)]
impl<T: Read + std::os::fd::AsRawFd + Send + 'static> ChildPipe for T {}

/// A child's piped stdout or stderr.
#[cfg(not(unix))]
pub trait ChildPipe: Read + Send + 'static {}
#[cfg(not(unix))]
impl<T: Read + Send + 'static> ChildPipe for T {}

/// A pipe being read on a thread of its own.
pub struct Capture {
    shared: Arc<Shared>,
    #[cfg(unix)]
    pipe: std::os::fd::RawFd,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    kept: Kept,
    /// When the last bytes arrived.
    #[cfg(unix)]
    last: Option<Instant>,
    /// The pipe has ended. Its descriptor is open until this is set.
    ended: bool,
    /// Nobody waits for more: what still arrives is dropped.
    taken: bool,
}

impl Capture {
    /// Read `pipe` to its end on a thread.
    pub fn start(pipe: impl ChildPipe, keep: Keep) -> Self {
        Self::spawn(pipe, keep, None)
    }

    /// [`Self::start`], also copying what arrives to `sink`.
    pub fn teed(pipe: impl ChildPipe, keep: Keep, sink: impl Write + Send + 'static) -> Self {
        Self::spawn(pipe, keep, Some(Box::new(sink)))
    }

    fn spawn(pipe: impl ChildPipe, keep: Keep, sink: Option<Box<dyn Write + Send>>) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                kept: Kept::new(keep),
                #[cfg(unix)]
                last: None,
                ended: false,
                taken: false,
            }),
            changed: Condvar::new(),
        });
        let capture = Self {
            shared: Arc::clone(&shared),
            #[cfg(unix)]
            pipe: pipe.as_raw_fd(),
        };
        std::thread::spawn(move || read_to_end(pipe, &shared, sink));
        capture
    }

    /// What was kept, once the pipe has ended. `exited` is when the child did.
    /// A process that still holds the pipe is waited for until it has been
    /// silent for [`HELPER_GRACE`], and for [`DRAIN_GRACE`] if it goes on
    /// writing (or the platform cannot tell). The pipe is read on after that, so
    /// that the process is neither blocked nor killed by it.
    pub fn finish(self, exited: Instant) -> Captured {
        let mut state = self.shared.lock();
        while !state.ended {
            let left = self
                .give_up_at(&state, exited)
                .map(|at| at.saturating_duration_since(Instant::now()));
            state = match left {
                None => self.shared.wait(state),
                Some(left) if left.is_zero() => break,
                Some(left) => self.shared.wait_at_most(state, left),
            };
        }
        state.kept.take()
    }

    /// When to stop waiting for the end of the pipe, `None` when it is certain
    /// to come. The pipe has not ended, so its descriptor is open for as long as
    /// `state` is locked.
    #[cfg(unix)]
    fn give_up_at(&self, state: &State, exited: Instant) -> Option<Instant> {
        let mut pfd = libc::pollfd {
            fd: self.pipe,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) } > 0;
        if ready && pfd.revents & libc::POLLHUP != 0 {
            // No process holds the write end.
            return None;
        }
        let latest = exited + DRAIN_GRACE;
        if ready {
            // The reader is behind: these bytes may be the child's.
            return Some(latest);
        }
        let silent_since = state.last.map_or(exited, |last| last.max(exited));
        Some(latest.min(silent_since + HELPER_GRACE))
    }

    #[cfg(not(unix))]
    fn give_up_at(&self, _state: &State, exited: Instant) -> Option<Instant> {
        Some(exited + DRAIN_GRACE)
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.shared.lock().taken = true;
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_at_most<'a>(
        &self,
        state: MutexGuard<'a, State>,
        time: Duration,
    ) -> MutexGuard<'a, State> {
        self.changed
            .wait_timeout(state, time)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

/// Marks the pipe as ended when dropped, however the reader stops.
struct EndOfPipe<'a>(&'a Shared);

impl Drop for EndOfPipe<'_> {
    fn drop(&mut self) {
        self.0.lock().ended = true;
        self.0.changed.notify_all();
    }
}

fn read_to_end(mut pipe: impl Read, shared: &Shared, mut sink: Option<Box<dyn Write + Send>>) {
    // Dropped before `pipe` closes: until then a caller may ask about it.
    let _end = EndOfPipe(shared);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let bytes = match pipe.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => &chunk[..read],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let mut state = shared.lock();
        if state.taken {
            continue;
        }
        state.kept.push(bytes);
        #[cfg(unix)]
        {
            state.last = Some(Instant::now());
        }
        drop(state);
        shared.changed.notify_all();
        if let Some(sink) = &mut sink {
            // A closed terminal must not stop the capture.
            let _ = sink.write_all(bytes).and_then(|()| sink.flush());
        }
    }
}

/// The part of a stream that is kept.
pub struct Kept {
    head: Vec<u8>,
    head_limit: usize,
    tail: VecDeque<u8>,
    tail_limit: usize,
    truncated: bool,
}

impl Kept {
    /// Nothing so far of a stream, of which `keep` says how much to keep.
    pub fn new(keep: Keep) -> Self {
        let (head_limit, tail_limit) = match keep {
            Keep::Head(limit) => (limit, 0),
            Keep::Ends(limit) => (limit / 2, limit - limit / 2),
        };
        Self {
            head: Vec::new(),
            head_limit,
            tail: VecDeque::new(),
            tail_limit,
            truncated: false,
        }
    }

    /// Add the next `bytes` of the stream.
    pub fn push(&mut self, bytes: &[u8]) {
        let room = self.head_limit - self.head.len();
        let (head, rest) = bytes.split_at(bytes.len().min(room));
        self.head.extend_from_slice(head);
        let excess = (self.tail.len() + rest.len()).saturating_sub(self.tail_limit);
        self.truncated |= excess > 0;
        self.tail.drain(..excess.min(self.tail.len()));
        self.tail
            .extend(&rest[rest.len().saturating_sub(self.tail_limit)..]);
    }

    /// Take what was kept, and leave nothing.
    pub fn take(&mut self) -> Captured {
        let mut bytes = std::mem::take(&mut self.head);
        if self.truncated && self.tail_limit > 0 {
            bytes.extend_from_slice(TRUNCATED);
        }
        bytes.extend(std::mem::take(&mut self.tail));
        Captured {
            bytes,
            truncated: self.truncated,
        }
    }
}

/// Wait at most `timeout` for `child`, kill its process group if it still runs
/// then, and return what it wrote to its piped stdout and stderr. With `tee`
/// both are copied to this process's stdout and stderr as they arrive.
pub fn output_within(
    mut child: Child,
    timeout: Duration,
    keep: Keep,
    tee: bool,
) -> std::io::Result<ChildOutput> {
    let _tree = crate::process::tree_of_command(&child);
    let pipes = Pipes::of(&mut child, keep, tee);
    let waited = wait_exit_within(&mut child, timeout);
    if !matches!(waited, Ok(Some(_))) {
        kill_process_group(&mut child);
    }
    let status = child.wait();
    let exited = Instant::now();
    let timed_out = waited?.is_none();
    Ok(ChildOutput {
        timed_out,
        ..pipes.finish(status?, exited)
    })
}

/// [`output_within`] for a `child` that leads its own process group, which is
/// killed when the child ends, and as soon as `stop`, asked with the child's pid
/// every few milliseconds while it runs, says so.
pub fn output_unless(
    mut child: Child,
    timeout: Duration,
    keep: Keep,
    stop: impl FnMut(u32) -> bool,
) -> std::io::Result<ChildOutput> {
    let mut group = guard_process_group(&child);
    let pipes = Pipes::of(&mut child, keep, false);
    let (status, ended) = group.wait_then_kill_unless(&mut child, timeout, stop)?;
    let exited = Instant::now();
    let status = status.map_or_else(|| child.wait(), Ok)?;
    Ok(ChildOutput {
        timed_out: ended == Ended::TimedOut,
        stopped: ended == Ended::Stopped,
        ..pipes.finish(status, exited)
    })
}

/// A child's piped stdout and stderr, being read.
struct Pipes {
    stdout: Option<Capture>,
    stderr: Option<Capture>,
}

impl Pipes {
    fn of(child: &mut Child, keep: Keep, tee: bool) -> Self {
        let stdout = child.stdout.take().map(|pipe| match tee {
            true => Capture::teed(pipe, keep, std::io::stdout()),
            false => Capture::start(pipe, keep),
        });
        let stderr = child.stderr.take().map(|pipe| match tee {
            true => Capture::teed(pipe, keep, std::io::stderr()),
            false => Capture::start(pipe, keep),
        });
        Self { stdout, stderr }
    }

    /// What there is once the child has ended with `status`, at `exited`.
    fn finish(self, status: ExitStatus, exited: Instant) -> ChildOutput {
        let finish = |capture: Option<Capture>| {
            capture
                .map(|capture| capture.finish(exited))
                .unwrap_or_default()
        };
        ChildOutput {
            status,
            timed_out: false,
            stopped: false,
            stdout: finish(self.stdout),
            stderr: finish(self.stderr),
        }
    }
}

#[cfg(test)]
mod kept_tests {
    use super::*;

    fn kept(keep: Keep, chunks: &[&[u8]]) -> Captured {
        let mut kept = Kept::new(keep);
        for chunk in chunks {
            kept.push(chunk);
        }
        kept.take()
    }

    fn captured(bytes: &[u8], truncated: bool) -> Captured {
        Captured {
            bytes: bytes.to_vec(),
            truncated,
        }
    }

    #[test]
    fn a_stream_within_the_limit_is_kept_whole() {
        for keep in [Keep::Head(8), Keep::Ends(8), Keep::Head(usize::MAX)] {
            assert_eq!(
                kept(keep, &[b"012", b"34567"]),
                captured(b"01234567", false),
                "{keep:?}"
            );
        }
        assert_eq!(kept(Keep::Ends(8), &[]), Captured::default());
    }

    #[test]
    fn the_first_bytes_of_a_longer_stream_are_kept() {
        for chunks in [&[&b"0123456789"[..]][..], &[b"01234", b"5", b"6789"]] {
            assert_eq!(kept(Keep::Head(6), chunks), captured(b"012345", true));
        }
    }

    #[test]
    fn both_ends_of_a_longer_stream_are_kept_with_a_line_between_them() {
        let both = captured(b"0123\n[bhf: subprocess output truncated]\ncdef", true);
        let chunks: [&[&[u8]]; 4] = [
            &[b"0123456789abcdef"],
            &[b"012", b"34567", b"89abcd", b"ef"],
            &[b"0123", b"456789abcdef"],
            &[b"0123456", b"789abcde", b"f"],
        ];
        for chunks in chunks {
            assert_eq!(kept(Keep::Ends(8), chunks), both, "{chunks:?}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;

    /// What a helper started by a test's child outlives the test's patience by.
    const HELPER_LIVES: Duration = Duration::from_secs(20);
    const PATIENCE: Duration = Duration::from_secs(10);

    fn child(script: &str) -> Child {
        let mut command = Command::new("sh");
        command
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::process::isolate_process_group(&mut command);
        command.spawn().unwrap()
    }

    /// Ends the helper whose pid a child printed on a line of its own.
    fn end_helper(stderr: &[u8]) {
        let text = String::from_utf8_lossy(stderr);
        let pid = text.lines().find_map(|line| line.strip_prefix("helper "));
        let pid = pid.expect("the child named its helper");
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
    }

    /// A sink that takes its time over every write and passes it on.
    struct Slow(Duration, mpsc::Sender<Vec<u8>>);

    impl Write for Slow {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.0);
            let _ = self.1.send(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn both_streams_come_back_with_the_exit_status() {
        let output = output_within(
            child("echo out; echo err >&2; exit 3"),
            PATIENCE,
            Keep::Ends(1024),
            false,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert!(!output.timed_out);
        assert_eq!(output.stdout.bytes, b"out\n");
        assert_eq!(output.stderr.bytes, b"err\n");
    }

    /// A process that the child started and that keeps its pipes does not hold
    /// the caller, and all the child wrote is there.
    #[test]
    fn a_helper_that_outlives_the_child_does_not_hold_its_output() {
        let script = format!(
            "sleep {} & echo helper $! >&2; head -c 300000 /dev/zero; echo end >&2",
            HELPER_LIVES.as_secs()
        );
        let started = Instant::now();
        let output = output_within(child(&script), PATIENCE, Keep::Ends(1 << 20), false).unwrap();
        let took = started.elapsed();
        end_helper(&output.stderr.bytes);
        assert!(took < PATIENCE, "{took:?}");
        assert!(output.status.success() && !output.timed_out);
        assert_eq!(
            output.stdout,
            Captured {
                bytes: vec![0; 300_000],
                truncated: false
            }
        );
        assert!(output.stderr.bytes.ends_with(b"end\n"));
    }

    /// A helper in a session of its own survives the kill at the timeout. It
    /// does not hold the caller either, and what the child wrote is kept.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_helper_that_escapes_the_kill_does_not_hold_the_output() {
        let script = format!(
            "setsid sleep {} & echo helper $! >&2; echo said; sleep 30",
            HELPER_LIVES.as_secs()
        );
        let started = Instant::now();
        let output = output_within(
            child(&script),
            Duration::from_millis(500),
            Keep::Ends(1024),
            false,
        )
        .unwrap();
        let took = started.elapsed();
        end_helper(&output.stderr.bytes);
        assert!(took < PATIENCE, "{took:?}");
        assert!(output.timed_out && !output.status.success());
        assert_eq!(output.stdout.bytes, b"said\n");
    }

    /// A reader that is behind when the child exits is waited for: what is
    /// still in the pipe is the child's.
    #[test]
    fn bytes_still_in_the_pipe_are_waited_for() {
        let mut child = child(&format!(
            "sleep {} & echo helper $! >&2; head -c 150000 /dev/zero",
            HELPER_LIVES.as_secs()
        ));
        let (forwarded, seen) = mpsc::channel();
        let stdout = Capture::teed(
            child.stdout.take().unwrap(),
            Keep::Head(1 << 20),
            Slow(HELPER_GRACE * 2, forwarded),
        );
        let stderr = Capture::start(child.stderr.take().unwrap(), Keep::Head(1024));
        assert!(child.wait().unwrap().success());
        let exited = Instant::now();
        let stdout = stdout.finish(exited);
        end_helper(&stderr.finish(exited).bytes);
        assert!(exited.elapsed() < PATIENCE);
        assert_eq!(stdout.bytes.len(), 150_000);
        // The sink gets every byte, too, the last of them after the caller
        // went on.
        let mut left = 150_000;
        while left > 0 {
            left -= seen.recv_timeout(PATIENCE).unwrap().len();
        }
    }

    /// A sink gets the whole of a stream that is kept in part.
    #[test]
    fn a_sink_gets_every_byte() {
        let mut child = child("printf 0123456789abcdef");
        let (forwarded, seen) = mpsc::channel();
        let sink = Slow(Duration::ZERO, forwarded);
        let stdout = Capture::teed(child.stdout.take().unwrap(), Keep::Ends(8), sink);
        assert!(child.wait().unwrap().success());
        assert!(stdout.finish(Instant::now()).truncated);
        let seen: Vec<u8> = seen.iter().flatten().collect();
        assert_eq!(seen, b"0123456789abcdef");
    }

    /// A helper that writes without a pause is not listened to for ever.
    #[test]
    fn a_helper_that_goes_on_writing_does_not_hold_the_output() {
        let started = Instant::now();
        let output = output_within(
            child("echo first; (while :; do echo more; sleep 0.05; done) & echo helper $! >&2"),
            PATIENCE,
            Keep::Head(1 << 20),
            false,
        )
        .unwrap();
        let took = started.elapsed();
        end_helper(&output.stderr.bytes);
        assert!(took >= DRAIN_GRACE && took < PATIENCE, "{took:?}");
        assert!(output.stdout.bytes.starts_with(b"first\n"));
    }

    /// The word of the caller ends the child and all it started, and what it wrote
    /// is there. One that ends on its own is not stopped.
    #[cfg(unix)]
    #[test]
    fn a_child_is_stopped_on_the_callers_word() {
        let has_said = std::env::temp_dir().join(format!("bhf-has-said-{}", std::process::id()));
        let script = format!(
            "echo said; : > '{}'; sleep 30 & sleep 30",
            has_said.display()
        );
        let started = Instant::now();
        let stopped = output_unless(child(&script), PATIENCE, Keep::Ends(1024), |_| {
            has_said.exists()
        });
        let took = started.elapsed();
        let _ = std::fs::remove_file(&has_said);
        let stopped = stopped.unwrap();
        assert!(stopped.stopped && !stopped.timed_out && !stopped.status.success());
        assert_eq!(stopped.stdout.bytes, b"said\n");
        assert!(took < PATIENCE, "{took:?}");

        let kept = Keep::Ends(1024);
        let ended = output_unless(child("echo said; exit 3"), PATIENCE, kept, |_| false).unwrap();
        assert!(!ended.stopped && !ended.timed_out);
        assert_eq!(ended.status.code(), Some(3));
        assert_eq!(ended.stdout.bytes, b"said\n");

        let timeout = Duration::from_millis(300);
        let late = output_unless(child("sleep 30"), timeout, kept, |_| false).unwrap();
        assert!(!late.stopped && late.timed_out);
    }

    /// Without a timeout the wait lasts as long as the child.
    #[test]
    fn the_longest_timeout_is_no_timeout() {
        let output = output_within(
            child("sleep 0.2; echo done"),
            Duration::MAX,
            Keep::Head(usize::MAX),
            false,
        )
        .unwrap();
        assert!(!output.timed_out);
        assert_eq!(output.stdout.bytes, b"done\n");
    }
}
