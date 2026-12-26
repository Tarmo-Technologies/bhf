// SPDX-License-Identifier: Apache-2.0

//! Inputs that the target rejects with an assertion that fails.
//!
//! It ends the process with an `abort()` then, as in a crash, and only what it
//! says tells the two apart. bhf does not hear that from the persistent process,
//! whose stderr goes nowhere, but for the report of a sanitizer's runtime. The run
//! of the input alone says it. The report has the calls that led to the assertion,
//! so the next time that it fails there no such run is needed.
//!
//! The calls are not all there is to it. A target can have one function that writes
//! any message and aborts, and an input that crashes can get there by the calls of an
//! assertion. So now and then one of these runs alone all the same.

use super::{crash_input_key, crash_of, HarnessRun};
use std::collections::HashMap;
use std::process::Output;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Whether the persistent process, which left `crash` on an input, ended with the
/// assertion that failed when the input ran `alone`.
fn ended(crash: &Output, alone: &HarnessRun) -> bool {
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

/// The calls that led to the assertions a run saw fail, with how often each did.
#[derive(Debug, Default)]
pub(super) struct Known(Mutex<HashMap<u64, u64>>);

impl Known {
    /// How many are remembered.
    const MOST: usize = 4096;
    /// One in so many failures is asked about, and more of the first ones.
    const ASKED_EVERY: u64 = 16;

    /// The persistent process left `crash` on an input that then ran `alone`: whether
    /// an assertion failed. If not, others with its calls may not have failed either.
    pub(super) fn heard(&self, crash: &Output, alone: &HarnessRun) -> bool {
        let failed = ended(crash, alone);
        let mut known = self.locked();
        if failed && known.len() < Self::MOST {
            if let Some(calls) = calls_to_abort(crash) {
                known.entry(calls).or_insert(1);
            }
        } else if !failed && !known.is_empty() {
            calls_to_abort(crash).map(|calls| known.remove(&calls));
        }
        failed
    }

    /// Whether `crash` is taken for what one of them leaves, without a run alone.
    pub(super) fn left(&self, crash: &Output) -> bool {
        let mut known = self.locked();
        if known.is_empty() {
            return false;
        }
        let Some(times) = calls_to_abort(crash).and_then(|calls| known.get_mut(&calls)) else {
            return false;
        };
        *times += 1;
        !times.is_power_of_two() && !times.is_multiple_of(Self::ASKED_EVERY)
    }

    fn locked(&self) -> MutexGuard<'_, HashMap<u64, u64>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// All the calls to the `abort()` that `crash` is, down to the driver's. `None` when
/// the process ended in another way, or no sanitizer reported it.
fn calls_to_abort(crash: &Output) -> Option<u64> {
    let stderr = String::from_utf8_lossy(&crash.stderr);
    corpus::parse_sanitizer_report(&stderr).filter(corpus::abort::is_abort)?;
    let calls = corpus::sanitizer::unsymbolized_frames(&stderr);
    (!calls.is_empty()).then(|| crash_input_key(calls.join(",").as_bytes()))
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

    /// How many of `count` such ends are taken for the assertion.
    fn taken(known: &Known, crash: &Output, count: usize) -> usize {
        (0..count).filter(|_| known.left(crash)).count()
    }

    /// By every call that led to it: a function that prints any message and aborts
    /// says something else to each of its callers, however deep it is.
    #[test]
    fn an_assertion_is_known_by_the_calls_that_led_to_it() {
        let known = Known::default();
        let deep = ["0x1059bb", "0x2", "0x3", "0x4", "0x5", "0x12c3a4"];
        let alone = HarnessRun::rejection(&format!("{FAILED}{}", aborted(&deep)));
        let failed = left(1 << 8, &aborted(&deep));
        assert_eq!(taken(&known, &failed, 100), 0);
        assert!(known.heard(&failed, &alone));
        assert!(taken(&known, &failed, 100) > 80);
        for other in [
            &["0x1059bb", "0x2", "0x3", "0x4", "0x5", "0x12d001"][..],
            &deep[..5],
            &["0x1060aa"],
        ] {
            assert_eq!(
                taken(&known, &left(1 << 8, &aborted(other)), 100),
                0,
                "{other:?}"
            );
        }

        // What is no report of an `abort()` is not told from another by its calls.
        let alone = HarnessRun::rejection(FAILED);
        for crash in [left(1 << 8, OVERFLOW), left(6, "")] {
            known.heard(&crash, &alone);
            assert_eq!(taken(&known, &crash, 100), 0, "{crash:?}");
        }
    }

    /// A crash can end in the same calls. So some of them run alone, and when one of
    /// those does not fail the assertion, all of them do again.
    #[test]
    fn an_assertion_is_asked_about_now_and_then_and_forgotten_when_it_did_not_fail() {
        let known = Known::default();
        let calls = ["0x1059bb", "0x12c3a4"];
        let failed = left(1 << 8, &aborted(&calls));
        let alone = HarnessRun::rejection(&format!("{FAILED}{}", aborted(&calls)));
        assert!(known.heard(&failed, &alone));
        let asked: Vec<usize> = (2..=64).filter(|_| !known.left(&failed)).collect();
        assert_eq!(asked, [2, 4, 8, 16, 32, 48, 64]);
        // It failed again, and is asked about no more often.
        assert!(known.heard(&failed, &alone));
        assert_eq!(taken(&known, &failed, 15), 15);

        let crash = format!("the free list is broken\n{}", aborted(&calls));
        let crashed = HarnessRun {
            sanitizer: corpus::parse_sanitizer_report(&crash),
            ..HarnessRun::default()
        };
        assert!(crashed.sanitizer.is_some());
        assert!(!known.heard(&failed, &crashed));
        assert_eq!(taken(&known, &failed, 100), 0);
    }

    #[test]
    fn no_more_than_so_many_assertions_are_remembered() {
        let known = Known::default();
        let alone = |call: usize| {
            let report = aborted(&[&format!("{:#x}", 0x1000 + call)]);
            (
                left(1 << 8, &report),
                HarnessRun::rejection(&format!("{FAILED}{report}")),
            )
        };
        for call in 0..=Known::MOST {
            let (crash, run) = alone(call);
            assert!(known.heard(&crash, &run));
        }
        assert!(taken(&known, &alone(Known::MOST - 1).0, 9) > 0);
        assert_eq!(taken(&known, &alone(Known::MOST).0, 9), 0);
    }
}
