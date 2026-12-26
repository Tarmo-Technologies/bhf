// SPDX-License-Identifier: Apache-2.0

//! Inputs that the target rejects with an assertion that fails.
//!
//! It ends the process with an `abort()` then, as in a crash, and only what it
//! says tells the two apart. bhf does not hear that from the persistent process,
//! whose stderr goes nowhere, but for the report of a sanitizer's runtime. The run
//! of the input alone says it. The report has the calls that led to the assertion,
//! so the next time that it fails there no such run is needed.

use super::{crash_of, HarnessRun, InLoopSymbolization};
use std::collections::HashSet;
use std::process::Output;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Whether the persistent process, which left `crash` on an input, ended with the
/// assertion that failed when the input ran `alone`.
pub(super) fn ended(crash: &Output, alone: &HarnessRun) -> bool {
    let Some(said) = alone.stderr.as_deref().filter(|_| alone.rejected) else {
        return false;
    };
    let left = String::from_utf8_lossy(&crash.stderr);
    if !crash_of(&crash.status, &left).is_some_and(|crash| corpus::abort::is_abort(&crash)) {
        return false;
    }
    // Where it was called. The frames below can be the driver's, which runs an
    // input alone from another place.
    let caller = |stderr: &str| {
        let frames = corpus::sanitizer::unsymbolized_frames(stderr);
        frames.into_iter().next()
    };
    match (caller(&left), caller(said)) {
        (Some(there), Some(alone)) => there == alone,
        // Without a sanitizer there is the signal, and no more.
        _ => true,
    }
}

/// The calls that led to the assertions a run saw fail.
#[derive(Debug, Default)]
pub(super) struct Known(Mutex<HashSet<String>>);

impl Known {
    /// How many are remembered.
    const MOST: usize = 4096;

    /// An assertion failed when the persistent process left `crash`.
    pub(super) fn add(&self, crash: &Output) {
        let mut known = self.locked();
        if known.len() < Self::MOST {
            known.extend(calls_to_abort(crash));
        }
    }

    /// Whether `crash` is what one of them leaves.
    pub(super) fn left(&self, crash: &Output) -> bool {
        let known = self.locked();
        !known.is_empty() && calls_to_abort(crash).is_some_and(|calls| known.contains(&calls))
    }

    fn locked(&self) -> MutexGuard<'_, HashSet<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `None` when the process ended in another way, or no sanitizer reported it.
fn calls_to_abort(crash: &Output) -> Option<String> {
    let stderr = String::from_utf8_lossy(&crash.stderr);
    let report = corpus::parse_sanitizer_report(&stderr).filter(corpus::abort::is_abort)?;
    InLoopSymbolization::signature(&report, Some(&stderr))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    const FAILED: &str = "main: records.c:13: int check(int): Assertion `size == 5' failed.\n";

    /// A sanitizer's report of an `abort()` called at `frames`, unsymbolized.
    fn aborted(frames: &[&str]) -> String {
        let mut report = "==9==ERROR: AddressSanitizer: ABRT on unknown address 0x03e8 (pc 0x7f)\n\
             \x20   #0 0x71321589e92c  (/lib/x86_64-linux-gnu/libc.so.6+0x9e92c)\n\
             \x20   #1 0x7132158288fe  (/lib/x86_64-linux-gnu/libc.so.6+0x288fe)\n"
            .to_owned();
        for (index, frame) in frames.iter().enumerate() {
            let index = index + 2;
            report.push_str(&format!("    #{index} 0x6484d9d669bb  (/w/main+{frame})\n"));
        }
        report + "\n"
    }

    fn left(raw: i32, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(raw),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    const OVERFLOW: &str = "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n\
         WRITE of size 9 at 0x1 thread T0\n\
         \x20   #0 0x6484d9d669bb  (/w/main+0x1059bb)\n\
         \x20   #1 0x6484d9d8c3a4  (/w/main+0x12c3a4)\n\n";

    #[test]
    fn a_process_that_ended_with_the_assertion_did_not_crash() {
        let alone = |frames| HarnessRun::rejection(&format!("{FAILED}{}", aborted(frames)));
        let crash = left(1 << 8, &aborted(&["0x1059bb", "0x12c3a4"]));
        // The driver's frames are others.
        assert!(ended(&crash, &alone(&["0x1059bb", "0x12d001"])));
        assert!(!ended(&crash, &alone(&["0x1060aa", "0x12c3a4"])));

        assert!(!ended(&left(1 << 8, OVERFLOW), &alone(&["0x1059bb"])));

        // The input alone is rejected in another way, or not at all.
        assert!(!ended(&crash, &HarnessRun::rejection("bad header\n")));
        assert!(!ended(&crash, &HarnessRun::default()));
    }

    /// A build without a sanitizer leaves the signal.
    #[test]
    fn the_signal_of_a_build_without_a_sanitizer_will_do() {
        let alone = HarnessRun::rejection(FAILED);
        assert!(ended(&left(6, ""), &alone));
        assert!(!ended(&left(11, ""), &alone));
        assert!(!ended(&left(6, ""), &HarnessRun::default()));
    }

    /// By every call that led to it: a function that prints any message and aborts
    /// says something else to each of its callers.
    #[test]
    fn an_assertion_is_known_by_the_calls_that_led_to_it() {
        let known = Known::default();
        let failed = left(1 << 8, &aborted(&["0x1059bb", "0x12c3a4"]));
        assert!(!known.left(&failed));
        known.add(&failed);
        assert!(known.left(&failed));
        for other in [&["0x1059bb", "0x12d001"][..], &["0x1059bb"], &["0x1060aa"]] {
            assert!(!known.left(&left(1 << 8, &aborted(other))), "{other:?}");
        }

        // What is no report of an `abort()` is not told from another by its calls.
        for crash in [left(1 << 8, OVERFLOW), left(6, "")] {
            known.add(&crash);
            assert!(!known.left(&crash), "{crash:?}");
        }
    }

    #[test]
    fn no_more_than_so_many_assertions_are_remembered() {
        let known = Known::default();
        let failed = |call: usize| left(1 << 8, &aborted(&[&format!("{:#x}", 0x1000 + call)]));
        for call in 0..=Known::MOST {
            known.add(&failed(call));
        }
        assert!(known.left(&failed(Known::MOST - 1)));
        assert!(!known.left(&failed(Known::MOST)));
    }
}
