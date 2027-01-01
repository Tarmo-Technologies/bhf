// SPDX-License-Identifier: Apache-2.0

//! Bounded subprocess capture for build/smoke-test commands that must inspect
//! stdout or stderr. Source-controlled build/import code can print forever, so
//! `Command::output` is not safe at this trust boundary.

use replay_min::capture::{output_unless, output_within, Keep};
use replay_min::process;
use std::io;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The last line of the stderr of a subprocess that was killed at its bound.
pub(crate) const TIMED_OUT: &str = "bhf: subprocess exceeded its wall-clock timeout";

/// What cut a replay off. It saw part of what the input does, so it stands for no
/// crash, coverage or behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CutOff {
    /// It ran past its timeout.
    Time,
    /// It took more than the [`replay_memory_mb`].
    Memory,
}

/// How much of what a subprocess prints is kept.
pub(crate) fn max_stream_bytes() -> usize {
    crate::resource_limits::dynamic_bytes(
        "BHF_MAX_SUBPROCESS_OUTPUT_BYTES",
        1024,
        4 * crate::resource_limits::MIB,
        4 * crate::resource_limits::MIB,
        64 * crate::resource_limits::MIB,
    )
}

pub(crate) struct BoundedOutput {
    pub(crate) output: Output,
    pub(crate) stdout_truncated: bool,
    pub(crate) stderr_truncated: bool,
    pub(crate) timed_out: bool,
}

/// See [`replay_memory_mb`]; 0 for no limit.
static REPLAY_MEMORY_MB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Hold the replays of this process to `limit_mb` MiB each, as `--rss-limit-mb` says
/// it: 0 is no limit. The first limit set stays.
pub(crate) fn set_replay_memory(limit_mb: usize) {
    let _ = REPLAY_MEMORY_MB.set(limit_mb);
}

/// The resident memory, in MiB, that a target may take when one of its inputs is
/// replayed, if that is limited. A fuzz pass holds the target to it, too, but the
/// same input can take more in another build of the target, or in another state of it.
/// `RLIMIT_AS` is no such limit: a sanitizer's shadow takes terabytes of it.
pub(crate) fn replay_memory_mb() -> Option<usize> {
    let limit = *REPLAY_MEMORY_MB.get_or_init(crate::auto::cli::default_auto_rss_limit_mb);
    (limit > 0).then_some(limit)
}

/// Whether the process `started`, or one that it started, takes more than a
/// replayed target may.
pub(crate) fn is_over_replay_memory(started: u32) -> bool {
    replay_memory_mb().is_some_and(|limit| {
        crate::fuzz::process_rss_mb(started).is_some_and(|resident| resident > limit)
    })
}

/// A whole-run deadline that every subprocess is clamped to.
///
/// Build steps carry generous individual timeouts (30 minutes for a compile),
/// which is right for one target and wrong for a bounded sweep: a single slow
/// build outlasted a `--campaign-time 150` run by minutes, so the budget the
/// operator set did not describe the run. Setting this makes every child
/// inherit "whatever is left", so the campaign ends when it was asked to.
static CAMPAIGN_DEADLINE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Work already in flight when the budget runs out gets this much longer to
/// finish, so the last target is cut off cleanly rather than mid-link.
///
/// A QUARTER of the campaign, capped at two minutes and floored at ten seconds
/// — not a flat two minutes. A round may start moments before the deadline and
/// its compile then runs for the whole grace, so a flat grace is added to every
/// campaign no matter how small: with `--campaign-time 120` it DOUBLED the
/// phase, and Proton's run came to 84s discovery + 120s campaign + 120s grace
/// against a 510s allowance. Scaling keeps the overshoot proportional to the
/// budget the operator actually set.
static CAMPAIGN_GRACE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();

/// The operator's whole campaign budget, used to size the grace and the
/// per-subprocess ceiling.
static CAMPAIGN_TOTAL: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();

/// Whether the campaign's end cuts no subprocess off: see [`outlast_campaign`].
static OUTLASTS: AtomicBool = AtomicBool::new(false);

/// As long as it is there, the campaign's end cuts no subprocess off.
pub(crate) struct OutlastsCampaign(());

/// For work that no longer starts once the campaign is over, but is finished
/// when it has: a build or a run that is cut off would pass for one that fails.
/// What any one subprocess may take still bounds it.
pub(crate) fn outlast_campaign() -> OutlastsCampaign {
    OUTLASTS.store(true, Ordering::SeqCst);
    OutlastsCampaign(())
}

impl Drop for OutlastsCampaign {
    fn drop(&mut self) {
        OUTLASTS.store(false, Ordering::SeqCst);
    }
}

/// How long after the campaign's deadline its work may still go on.
pub(crate) fn campaign_grace() -> Duration {
    *CAMPAIGN_GRACE.get().unwrap_or(&Duration::from_secs(120))
}

/// Bound every subsequent subprocess by `deadline`. Idempotent: the first
/// deadline set for a process wins, so nested code cannot extend it.
///
/// `campaign` is the operator's total budget, used to size the grace.
pub(crate) fn set_campaign_deadline(deadline: Instant, campaign: Option<Duration>) {
    let _ = CAMPAIGN_DEADLINE.set(deadline);
    if let Some(campaign) = campaign {
        let _ = CAMPAIGN_TOTAL.set(campaign);
        // Publish the same ceiling to crates that spawn compilers themselves and
        // cannot depend on this module (compiler_adapter runs gprbuild).
        std::env::set_var(
            "BHF_SUBPROCESS_TIMEOUT_SECS",
            (campaign / 4)
                .max(Duration::from_secs(15))
                .as_secs()
                .to_string(),
        );
        let _ = CAMPAIGN_GRACE
            .set((campaign / 4).clamp(Duration::from_secs(10), Duration::from_secs(120)));
    }
}

/// Has the operator's budget passed? Callers use this to stop starting work
/// that cannot finish, and to report an honest "budget exhausted" instead of a
/// mystery build failure. Deliberately the REAL deadline, not the grace-padded
/// one the subprocess clamp uses: work already running gets the grace, new
/// rounds do not.
pub(crate) fn campaign_budget_exhausted() -> bool {
    CAMPAIGN_DEADLINE
        .get()
        .is_some_and(|deadline| Instant::now() >= *deadline)
}

/// The effective timeout: the caller's, or the time left in the campaign (plus
/// the grace) when that is shorter. A floor keeps a nearly-expired budget from
/// spawning processes that are killed before they can do anything.
fn clamp_to_campaign(timeout: Duration) -> Duration {
    let Some(deadline) = CAMPAIGN_DEADLINE.get() else {
        return timeout;
    };
    let remaining = if OUTLASTS.load(Ordering::SeqCst) {
        Duration::MAX
    } else {
        (*deadline + campaign_grace())
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(5))
    };
    // No SINGLE subprocess may take more than a quarter of the campaign, even
    // while the whole budget is still unspent. Remaining-time alone does not stop
    // the FIRST build from eating everything: on AdaCore/gnat-llvm one generated
    // harness sent `gnat1` into a spin and, because the budget was untouched, the
    // clamp allowed it the entire campaign — one target consumed the run and it
    // was killed with nothing to show. A build that cannot finish in a quarter of
    // the budget leaves no time to fuzz what it produces.
    timeout.min(remaining).min(per_call_ceiling())
}

/// The most any one subprocess may take: a quarter of the campaign, floored at
/// 15s so a small budget can still run a compiler. Unbounded with no campaign.
fn per_call_ceiling() -> Duration {
    CAMPAIGN_TOTAL
        .get()
        .map(|total| (*total / 4).max(Duration::from_secs(15)))
        .unwrap_or(Duration::MAX)
}

/// Point a command that executes TARGET code at its own binary's directory.
///
/// Target code runs with attacker-controlled input and does whatever it likes
/// with the filesystem. Inheriting bhf's CWD means those writes land wherever
/// the user happened to invoke bhf — very often the tree being scanned. An
/// empty file literally named `AAAAAA` turned up in this repository's root after a
/// sweep, which is a fuzz input used as a filename.
///
/// Beyond the mess, it breaks `--resume`: a write into the scanned tree changes
/// the source identity the next run compares against, so a run can invalidate its
/// own fingerprint. The harness's own directory is under the work dir, so writes
/// stay with the run that caused them, and out of the way of the other harnesses
/// that run at the same time.
pub(crate) fn run_target_beside_binary(command: &mut Command, binary: &std::path::Path) {
    if let Some(dir) = binary.parent().filter(|dir| dir.is_dir()) {
        command.current_dir(dir);
    }
}

/// A command that runs the target `binary` in its own directory
/// ([`run_target_beside_binary`]), killed after `seconds` by coreutils `timeout`
/// where that is on `PATH`. Callers run it with [`bounded_replay_output`],
/// whose bound is the only one where no wrapper runs; the wrapper makes sure
/// the binary itself dies (`timeout` signals the program it execs). Never on
/// Windows: `timeout` there is the console pause command
/// (`System32\timeout.exe`), which rejects `-s KILL` and runs nothing, so a
/// replay through it saw no crash at all.
pub(crate) fn killed_after(binary: &std::path::Path, seconds: u32) -> Command {
    let mut command = if cfg!(unix) && which::which("timeout").is_ok() {
        let mut command = Command::new("timeout");
        command
            .arg("-s")
            .arg("KILL")
            .arg(seconds.to_string())
            .arg(binary);
        command
    } else {
        Command::new(binary)
    };
    run_target_beside_binary(&mut command, binary);
    command
}

/// Run a command to completion with INHERITED stdio (so compiler output still
/// streams to the terminal), bounded by the same campaign clamp as
/// [`output_with_timeout`], in its own process group so a timeout kills the
/// whole tree.
///
/// `Command::status()` does none of that. A generated Ada harness that sent
/// `gnat1` into a spin ran `gprbuild` for the entire campaign on
/// AdaCore/gnat-llvm, and because the child was neither grouped nor
/// death-signalled it SURVIVED bhf being killed: orphaned `gprbuild`/`gcc`/
/// `gnat1` processes were found still running 39 hours after their sweep,
/// stealing CPU from every later run on the machine.
/// Spawn, riding out the two transient failures that make an `exec` of a FRESHLY
/// WRITTEN executable fail.
///
/// `ExecutableFileBusy` (`ETXTBSY`): the kernel refuses to exec a file that is
/// still open for writing ANYWHERE. bhf's whole shape is build-then-run — a
/// harness build followed immediately by a fuzz or replay of the binary it just
/// produced — and in a multi-threaded process a child forked by one thread
/// inherits a write descriptor another thread has not closed yet. The window is
/// microseconds, so it surfaces only under load: as an intermittent CI failure
/// that reads like a broken harness rather than a race.
///
/// `WouldBlock` (`EAGAIN`) covers a transient fork failure when a loaded box is
/// briefly out of process slots.
///
/// Placed here, at the one spawn every bounded subprocess goes through, rather
/// than at each call site: `replay` got its own copy of this in 0.2.27 and the
/// multicore worker spawn and the TSan/MSan corpus replays were all still exposed.
/// Matched on `ErrorKind` rather than raw errno so it compiles on every target.
fn spawn_riding_out_transients(command: &mut Command) -> io::Result<std::process::Child> {
    const RETRY_DELAY: Duration = Duration::from_millis(25);
    const RETRIES: usize = 40; // ~1s total, far longer than either window lasts
    for _ in 0..RETRIES {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) => {
                if !matches!(
                    error.kind(),
                    io::ErrorKind::ExecutableFileBusy | io::ErrorKind::WouldBlock
                ) {
                    return Err(error);
                }
                std::thread::sleep(RETRY_DELAY);
            }
        }
    }
    command.spawn()
}

/// Run a command with bounded stdout/stderr and a wall-clock timeout. Both pipes
/// are drained concurrently so a noisy child cannot deadlock on a full pipe.
pub(crate) fn output_with_timeout(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    capture_with_timeout(command, clamp_to_campaign(timeout), max_stream_bytes())
        .map(|captured| captured.output)
}

/// As [`output_with_timeout`], plus whether the child was KILLED for exceeding its
/// wall clock.
///
/// A timed-out child is reported to the caller as a normal non-success exit, which
/// is indistinguishable from the target itself failing — so a consumer that treats
/// "not a success" as a measured result silently converts "we never finished
/// looking" into "we looked and found nothing". Callers whose conclusion depends on
/// the run having COMPLETED (the sanitizer replays) need the distinction.
pub(crate) fn output_with_timeout_flagged(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(Output, bool)> {
    capture_with_timeout(command, clamp_to_campaign(timeout), max_stream_bytes())
        .map(|captured| (captured.output, captured.timed_out))
}

/// Run a command that replays an input on a target, bounded like
/// [`output_with_timeout`] and by the [`replay_memory_mb`], and what cut it off, if
/// that did.
pub(crate) fn replay_output(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(Output, Option<CutOff>)> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    process::isolate_process_group(command);
    let child = spawn_riding_out_transients(command)?;
    let timeout = clamp_to_campaign(timeout);
    let keep = Keep::Ends(max_stream_bytes());
    let ran = output_unless(child, timeout, keep, is_over_replay_memory)?;
    let cut_off = if ran.stopped {
        Some(CutOff::Memory)
    } else {
        ran.timed_out.then_some(CutOff::Time)
    };
    let output = Output {
        status: ran.status,
        stdout: ran.stdout.bytes,
        stderr: ran.stderr.bytes,
    };
    Ok((output, cut_off))
}

/// [`replay_output`] of a [`killed_after`] command, whose own seconds `timeout`
/// should exceed. `timeout` is the only bound on Windows, and on a Unix host without
/// coreutils `timeout`; a run that the wrapper ended (exit 124, or 137 for its
/// SIGKILL) was cut off as well.
pub(crate) fn bounded_replay_output(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(Output, Option<CutOff>)> {
    let (output, cut_off) = replay_output(command, timeout)?;
    let wrapper_killed = cfg!(unix) && matches!(output.status.code(), Some(124 | 137));
    let cut_off = cut_off.or(wrapper_killed.then_some(CutOff::Time));
    Ok((output, cut_off))
}

/// As [`output_with_timeout`], but the child's stdout and stderr are also
/// copied to this process's stdout and stderr as they arrive. A long build
/// stays visible to the operator while its bounded output is kept for
/// diagnosis afterwards. The flag is true when the child was killed for
/// exceeding `timeout`.
pub(crate) fn output_with_timeout_teed(
    command: &mut Command,
    timeout: Duration,
) -> io::Result<(Output, bool)> {
    capture_impl(
        command,
        None,
        clamp_to_campaign(timeout),
        max_stream_bytes(),
        true,
    )
    .map(|captured| (captured.output, captured.timed_out))
}

/// Run a command that answers what it reads from its stdin, bounded like
/// [`output_with_timeout`]. The answers are read while `questions` are written:
/// a caller that writes them all first waits for the command to take the rest,
/// and the command for its answers to be read.
pub(crate) fn answers_with_timeout(
    command: &mut Command,
    questions: Vec<u8>,
    timeout: Duration,
    max_stream_bytes: usize,
) -> io::Result<BoundedOutput> {
    capture_impl(
        command,
        Some(questions),
        clamp_to_campaign(timeout),
        max_stream_bytes,
        false,
    )
}

/// Variant for consumers (notably external analyzer JSON) that need to reject a
/// truncated stream rather than treating the bounded head/tail as complete data.
pub(crate) fn capture_with_timeout(
    command: &mut Command,
    timeout: Duration,
    max_stream_bytes: usize,
) -> io::Result<BoundedOutput> {
    capture_impl(command, None, timeout, max_stream_bytes, false)
}

/// Run `command` with `input`, if any, on its stdin.
fn capture_impl(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Duration,
    max_stream_bytes: usize,
    tee: bool,
) -> io::Result<BoundedOutput> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    process::isolate_process_group(command);
    let mut child = spawn_riding_out_transients(command)?;
    if let Some(input) = input {
        // The writer ends with the child, which closes the pipe.
        drop(process::feed_stdin(&mut child, input));
    }
    let mut ran = output_within(child, timeout, Keep::Ends(max_stream_bytes), tee)?;
    if ran.timed_out {
        let note = format!("\n{TIMED_OUT}\n");
        ran.stderr.bytes.extend_from_slice(note.as_bytes());
    }
    Ok(BoundedOutput {
        output: Output {
            status: ran.status,
            stdout: ran.stdout.bytes,
            stderr: ran.stderr.bytes,
        },
        stdout_truncated: ran.stdout.truncated,
        stderr_truncated: ran.stderr.truncated,
        timed_out: ran.timed_out,
    })
}

/// A target that takes much memory on one input, for the tests of what bounds a
/// replay.
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod greedy {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// What a test allows it.
    pub(crate) const LIMIT_MB: usize = 300;
    /// The input it takes 600 MB on, for as long as it is let.
    pub(crate) const INPUT: &str = "MORE";

    pub(crate) fn write_target(path: &Path) {
        let script = format!(
            "#!/bin/sh\ncase \"$(cat \"$1\")\" in\n\
             {INPUT}) exec dd if=/dev/zero of=/dev/null bs=600M count=1000 ;;\n\
             esac\nexit 0\n"
        );
        std::fs::write(path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Whether this process is the calling test's own. If not, the test is run in
    /// one, and has passed there. The memory limit is set once for a process, and
    /// `cargo test` runs every test in the same one, where another test may be the
    /// first to ask for it and leave it at its default.
    pub(crate) fn in_own_process(test: &str) -> bool {
        const MARK: &str = "BHF_TEST_IN_OWN_PROCESS";
        if std::env::var_os(MARK).is_some_and(|name| name == test) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .env(MARK, test)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A replay bounded by [`killed_after`] runs the binary: through coreutils
    /// `timeout` on Unix, directly on Windows, where `timeout` is the console
    /// pause command and ran nothing. The test binary lists its own tests.
    #[test]
    fn a_command_killed_after_a_timeout_runs_the_binary() {
        let binary = std::env::current_exe().unwrap();
        let mut command = killed_after(&binary, 30);
        if cfg!(unix) && which::which("timeout").is_ok() {
            assert_eq!(command.get_program(), "timeout");
        } else {
            assert_eq!(command.get_program(), binary.as_os_str());
        }
        let output = output_with_timeout(
            command.args(["--list", "a_command_killed_after_a_timeout_runs_the_binary"]),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("a_command_killed_after_a_timeout_runs_the_binary"),
            "{output:?}"
        );
    }

    /// A replay killed at bhf's own bound is cut off, not finished: with no
    /// `timeout` wrapper (Windows, or a Unix host without coreutils) the
    /// killed child's status is an ordinary failure (Windows) or a signal
    /// (Unix), neither of which is the wrapper's 124 or 137.
    #[test]
    fn a_replay_killed_at_its_bound_is_cut_off() {
        let mut sleeper = if cfg!(windows) {
            let mut ping = Command::new("ping");
            ping.args(["-n", "30", "127.0.0.1"]);
            ping
        } else {
            let mut sleep = Command::new("sleep");
            sleep.arg("30");
            sleep
        };
        let started = Instant::now();
        let (output, cut_off) =
            bounded_replay_output(&mut sleeper, Duration::from_millis(500)).unwrap();
        assert_eq!(cut_off, Some(CutOff::Time), "{output:?}");
        assert!(started.elapsed() < Duration::from_secs(20), "{output:?}");
    }

    /// Where the coreutils wrapper runs, its timeout statuses (124, and 137
    /// for `-s KILL`) cut the replay off; any other exit is a finished run.
    #[test]
    #[cfg(unix)]
    fn a_replay_the_timeout_wrapper_killed_is_cut_off() {
        let time = Some(CutOff::Time);
        for (code, cut) in [(124, time), (137, time), (1, None), (0, None)] {
            let (output, cut_off) = bounded_replay_output(
                Command::new("sh").args(["-c", &format!("exit {code}")]),
                Duration::from_secs(20),
            )
            .unwrap();
            assert_eq!(cut_off, cut, "exit {code}: {output:?}");
        }
    }

    /// A replay that takes more memory than a target may is killed long before its
    /// timeout, with the wrapper that runs it, and one that takes less is not.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_replay_is_cut_off_at_the_memory_limit() {
        if !greedy::in_own_process("command_output::tests::a_replay_is_cut_off_at_the_memory_limit")
        {
            return;
        }
        set_replay_memory(greedy::LIMIT_MB);
        let dir = crate::test_support::TestDir::new("replay-memory");
        let target = dir.join("target.sh");
        greedy::write_target(&target);
        let input = dir.join("input");
        let started = Instant::now();
        for (bytes, cut) in [(greedy::INPUT, Some(CutOff::Memory)), ("less", None)] {
            std::fs::write(&input, bytes).unwrap();
            let mut replay = killed_after(&target, 100);
            let (output, cut_off) =
                bounded_replay_output(replay.arg(&input), Duration::from_secs(120)).unwrap();
            assert_eq!(cut_off, cut, "{bytes}: {output:?}");
            assert_eq!(output.status.success(), cut.is_none(), "{output:?}");
        }
        assert!(started.elapsed() < Duration::from_secs(60));
    }

    #[test]
    #[cfg(unix)]
    fn teed_capture_keeps_both_streams_and_reports_a_timeout() {
        let (output, timed_out) = output_with_timeout_teed(
            Command::new("sh").args(["-c", "echo built; echo 'undefined reference' >&2; exit 2"]),
            Duration::from_secs(20),
        )
        .unwrap();
        assert!(!timed_out);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "built\n");
        assert!(String::from_utf8_lossy(&output.stderr).contains("undefined reference"));

        let (output, timed_out) = output_with_timeout_teed(
            Command::new("sh").args(["-c", "sleep 30"]),
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(timed_out);
        assert!(!output.status.success());
    }

    #[test]
    #[cfg(unix)]
    fn a_freshly_written_executable_still_open_for_writing_is_retried_not_failed() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        // The build-then-run shape of bhf: a harness is written and executed
        // moments later. Holding the writer open reproduces deterministically the
        // ETXTBSY a loaded host hits by accident, which used to surface as a hard
        // "failed to start" — and, in the sanitizer replays, as a silent zero.
        let dir = crate::test_support::TestDir::new("etxtbsy");
        let script = dir.join("fresh.sh");
        let mut writer = std::fs::File::create(&script).unwrap();
        writer.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
        writer.flush().unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let bare = Command::new(&script).spawn();
        let reproduced = matches!(
            &bare,
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy
        );
        if let Ok(mut child) = bare {
            let _ = child.wait();
        }

        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            drop(writer);
        });
        let out = output_with_timeout(&mut Command::new(&script), Duration::from_secs(10));
        releaser.join().unwrap();
        assert!(
            out.is_ok(),
            "a bounded spawn must ride out ETXTBSY, got {:?}",
            out.err()
        );
        assert!(out.unwrap().status.success());
        if !reproduced {
            eprintln!("note: this filesystem did not produce ETXTBSY for an open writer");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    fn captures_both_streams() {
        let output = output_with_timeout(
            Command::new("sh")
                .arg("-c")
                .arg("printf out; printf err >&2"),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
    }

    /// The answers fill their pipe while the questions are still being written.
    #[test]
    #[cfg(unix)]
    fn a_command_is_answered_while_it_is_asked() {
        let questions = vec![b'?'; 1 << 20];
        let answers = answers_with_timeout(
            &mut Command::new("cat"),
            questions.clone(),
            Duration::from_secs(30),
            usize::MAX,
        )
        .unwrap();
        assert!(!answers.timed_out);
        assert!(answers.output.stdout == questions);
    }

    #[test]
    #[cfg(unix)]
    fn a_command_that_takes_no_question_is_killed_at_its_bound() {
        let started = Instant::now();
        let answers = answers_with_timeout(
            Command::new("sleep").arg("30"),
            vec![b'?'; 1 << 20],
            Duration::from_millis(200),
            usize::MAX,
        )
        .unwrap();
        assert!(answers.timed_out);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Waiting blocks until the child exits: a sleep between looks adds its
    /// length to every replay.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_capture_blocks_until_the_child_exits() {
        let waits = crate::test_support::waits_during(|| {
            let output = output_with_timeout(
                Command::new("sh").args(["-c", "echo said; sleep 0.4"]),
                Duration::from_secs(20),
            )
            .unwrap();
            assert_eq!(output.stdout, b"said\n");
        });
        assert!(waits <= 8, "a 400 ms child took {waits} waits to capture");
    }

    #[test]
    #[cfg(unix)]
    fn timeout_reaps_descendants_holding_capture_pipes() {
        let start = Instant::now();
        let output = output_with_timeout(
            Command::new("sh").arg("-c").arg("sleep 30 & wait"),
            Duration::from_millis(50),
        )
        .unwrap();
        assert!(!output.status.success());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("wall-clock timeout"));
    }

    /// A build that leaves a compiler server running, which keeps the build's
    /// stdout and stderr, ends when the build does, and what it said is kept.
    #[test]
    #[cfg(unix)]
    fn a_helper_that_keeps_the_pipes_does_not_hold_up_a_build() {
        type Run = fn(&mut Command, Duration) -> io::Result<(Output, bool)>;
        for run in [output_with_timeout_flagged as Run, output_with_timeout_teed] {
            let started = Instant::now();
            let (output, timed_out) = run(
                Command::new("sh").args([
                    "-c",
                    "sleep 20 & echo $!; echo 'undefined reference' >&2; exit 2",
                ]),
                Duration::from_secs(60),
            )
            .unwrap();
            let took = started.elapsed();
            let helper = String::from_utf8(output.stdout).unwrap();
            let ended = Command::new("kill").arg(helper.trim()).status().unwrap();
            assert!(took < Duration::from_secs(10), "{took:?}");
            assert!(ended.success(), "the helper was left alone");
            assert!(!timed_out);
            assert_eq!(output.status.code(), Some(2));
            assert_eq!(output.stderr, b"undefined reference\n");
        }
    }

    /// Each stream says for itself whether bytes were left out.
    #[test]
    #[cfg(unix)]
    fn bounded_capture_reports_truncation() {
        for (script, truncated) in [
            (
                "printf 0123456789abcdef; printf 01234567 >&2",
                (true, false),
            ),
            (
                "printf 01234567; printf 0123456789abcdef >&2",
                (false, true),
            ),
        ] {
            let captured = capture_with_timeout(
                Command::new("sh").args(["-c", script]),
                Duration::from_secs(20),
                8,
            )
            .unwrap();
            assert_eq!(
                (captured.stdout_truncated, captured.stderr_truncated),
                truncated
            );
            let (cut, whole) = if truncated.0 {
                (captured.output.stdout, captured.output.stderr)
            } else {
                (captured.output.stderr, captured.output.stdout)
            };
            assert_eq!(whole, b"01234567");
            assert_eq!(cut, b"0123\n[bhf: subprocess output truncated]\ncdef");
        }
    }

    #[test]
    fn a_campaign_deadline_clamps_subprocess_timeouts_but_grants_a_grace() {
        let build = Duration::from_secs(1800);
        // Without a deadline the caller's timeout is used verbatim.
        assert_eq!(clamp_to_campaign(build), build);

        // With one, a generous build timeout is cut to what is left plus the
        // grace: a 30-minute compile must not outlive a two-minute campaign.
        set_campaign_deadline(
            Instant::now() + Duration::from_secs(2),
            Some(Duration::from_secs(48)),
        );
        // The grace is a quarter of the campaign, not a flat two minutes, so a
        // small budget is not doubled by the margin.
        assert_eq!(campaign_grace(), Duration::from_secs(12));
        let left = Duration::from_secs(2) + campaign_grace();
        let clamped = clamp_to_campaign(build);
        assert!(clamped <= left, "clamped to {clamped:?}");
        assert!(
            clamped >= Duration::from_secs(5),
            "a floor keeps work possible"
        );
        // Work that is finished once it has started is not cut off at the end.
        // The most that one subprocess may take still bounds it.
        let outlasts = outlast_campaign();
        assert_eq!(clamp_to_campaign(build), Duration::from_secs(15));
        drop(outlasts);
        assert!(clamp_to_campaign(build) <= left);
        // A timeout shorter than the remaining budget is left alone.
        assert_eq!(
            clamp_to_campaign(Duration::from_secs(3)),
            Duration::from_secs(3)
        );
        // The budget itself has not passed yet, so new work may still start.
        assert!(!campaign_budget_exhausted());
    }
}
