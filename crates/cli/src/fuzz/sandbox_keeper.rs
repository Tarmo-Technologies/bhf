// SPDX-License-Identifier: Apache-2.0

//! A harness that serves inputs itself, started in its sandbox by bhf.
//!
//! One that does not come back from an input would run on when bhf is killed: the
//! kernel does not tell firejail, a setuid program, that its parent is gone. So
//! bhf is started in the sandbox and stays there beside the harness, to end it
//! when nobody can write to its stdin any more.

use replay_min::process::wait_exit_within;
use replay_min::{HarnessFile, HarnessRunner};
use std::fs::File;
use std::io::Read;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

/// What bhf is started with, in place of a command, to be that.
pub(crate) const KEEP: &str = "__keep-sandboxed-harness";
/// How often it looks whether whoever started it is still there.
const HANGUP_CHECK_INTERVAL: Duration = Duration::from_millis(250);
/// How long the harness has to end by itself at the end of its inputs.
const END_GRACE: Duration = Duration::from_secs(1);

/// The harness to start: the first line of stdin.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    runner: HarnessRunner,
    events: PathBuf,
}

/// The command that starts the harness of `runner` to serve inputs itself, and
/// what its stdin is to begin with, which is nothing without a sandbox.
pub(super) fn command(runner: &HarnessRunner, events: &Path) -> Result<(Command, String), String> {
    let in_its_sandbox = match super::sandboxed::bhf() {
        Some(bhf) => runner.command_in_its_sandbox(bhf, HarnessFile::Events(events)),
        None => Ok(None),
    };
    let Some(mut command) = in_its_sandbox.map_err(|error| error.to_string())? else {
        let command = runner.command_for_events(events);
        return Ok((command.map_err(|error| error.to_string())?, String::new()));
    };
    command.arg(KEEP);
    let kept = Kept {
        runner: runner.clone().without_its_sandbox(),
        events: events.to_path_buf(),
    };
    let kept = serde_json::to_string(&kept).map_err(|error| error.to_string())?;
    Ok((command, kept + "\n"))
}

/// Start the harness that stdin begins with, leave it the rest of stdin, and stay
/// until it ends. It is killed when whoever writes to stdin is gone.
pub(crate) fn keep() -> i32 {
    let mut harness = match start() {
        Ok(harness) => harness,
        Err(why) => {
            bhfeprintln!("bhf: {why}");
            return 1;
        }
    };
    // The end of the harness shows at the other end of its stdout.
    // SAFETY: nothing here writes to stdout.
    unsafe { libc::close(libc::STDOUT_FILENO) };
    let mut hung_up = false;
    loop {
        let wait = if hung_up {
            END_GRACE
        } else {
            HANGUP_CHECK_INTERVAL
        };
        match wait_exit_within(&mut harness, wait) {
            Ok(Some(status)) => return status.code().unwrap_or(1),
            Ok(None) if hung_up => {
                let _ = harness.kill();
            }
            Ok(None) => hung_up = stdin_hung_up(),
            Err(_) => return 1,
        }
    }
}

fn start() -> Result<Child, String> {
    // SAFETY: stdin stays open, and nothing else here reads it.
    let mut stdin = ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDIN_FILENO) });
    // Not a byte more than the line: the rest is for the harness.
    let (mut line, mut byte) = (Vec::new(), [0]);
    while stdin.read_exact(&mut byte).is_ok() && byte != *b"\n" {
        line.extend(byte);
    }
    let kept: Kept = serde_json::from_slice(&line).map_err(|error| error.to_string())?;
    let mut command = kept
        .runner
        .command_for_events(&kept.events)
        .map_err(|error| error.to_string())?;
    let harness = command.spawn();
    harness.map_err(|error| format!("start '{}': {error}", kept.runner.harness_path().display()))
}

fn stdin_hung_up() -> bool {
    let mut stdin = [libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: 0,
        revents: 0,
    }];
    replay_min::process::poll(&mut stdin, 0) > 0 && stdin[0].revents & libc::POLLHUP != 0
}
