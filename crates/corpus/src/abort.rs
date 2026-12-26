// SPDX-License-Identifier: Apache-2.0

//! What the end of a process that called `abort()` comes to.
//!
//! With `handle_abort=1` a sanitizer's runtime answers SIGABRT with a report of
//! the kind `ABRT`, which says where the call was and not what it was for. That
//! the process said before, if at all:
//!
//! * A runtime that reports a failure of its own and then aborts (a Rust panic,
//!   an uncaught C++ exception) has said what the finding is.
//! * With an assertion that fails, or a panic of its own, the target rejects its
//!   input, and there is no finding.
//! * Any other abort is a crash by SIGABRT, and its stack tells one from another.

use crate::sanitizer::{
    asan_crash_stack, parse_runtime_report, SanitizerReport, StackFrame, FATAL_SIGNAL_KIND,
};

/// The signal of an `abort()`.
pub const SIGNAL: &str = "SIGABRT";

/// The kind a sanitizer's runtime reports it under.
pub(crate) const REPORTED_KIND: &str = "ABRT";

/// An `abort()` that a sanitizer's runtime reported.
pub(crate) struct Abort<'a> {
    /// What the process wrote before the report.
    before: &'a str,
    /// The report, from its `ERROR:` on.
    report: &'a str,
}

impl<'a> Abort<'a> {
    /// The one in `stderr`, whichever runtime reported it.
    pub(crate) fn find(stderr: &'a str) -> Option<Self> {
        let (at, _) = stderr
            .match_indices("ERROR: ")
            .find(|(at, _)| opens_report(&stderr[*at..]))?;
        Some(Self {
            before: &stderr[..at],
            report: &stderr[at..],
        })
    }

    /// Its stack as the runtime printed it, with the frames of libc that lead from
    /// the call to the signal.
    pub(crate) fn stack(&self) -> Vec<StackFrame> {
        asan_crash_stack(self.report)
    }

    /// The report it is judged to be, `None` when the target rejected its input.
    pub(crate) fn judged(&self) -> Option<SanitizerReport> {
        if let Some(report) = parse_runtime_report(self.before) {
            return Some(report);
        }
        if is_rejection(self.before) {
            return None;
        }
        let mut stack = self.stack();
        let own = stack.iter().position(|frame| !leads_to_the_signal(frame));
        stack.drain(..own.unwrap_or(stack.len()));
        Some(SanitizerReport {
            kind: FATAL_SIGNAL_KIND.to_owned(),
            rule_id: "BHF-210",
            stack,
            message: match runtime_words(self.before) {
                Some(words) => format!("harness crashed with {SIGNAL}: {words}"),
                None => format!("harness crashed with {SIGNAL} — a reachable crash"),
            },
            check: Some(SIGNAL.to_owned()),
            ..SanitizerReport::default()
        })
    }
}

/// Whether `text` begins with the `ERROR:` line of an `abort()`:
/// `ERROR: AddressSanitizer: ABRT on unknown address 0x03e8...`.
pub(crate) fn opens_report(text: &str) -> bool {
    text.strip_prefix("ERROR: ")
        .and_then(|text| text.split_once(": "))
        .is_some_and(|(runtime, kind)| {
            runtime.ends_with("Sanitizer")
                && runtime.bytes().all(|byte| byte.is_ascii_alphabetic())
                && kind.split(' ').next() == Some(REPORTED_KIND)
        })
}

/// Whether `report` is that of an `abort()` which was no rejection of the input,
/// with a sanitizer's runtime to report it or without one.
pub fn is_abort(report: &SanitizerReport) -> bool {
    report.sanitizer.is_none()
        && report.kind == FATAL_SIGNAL_KIND
        && report.check.as_deref() == Some(SIGNAL)
}

/// Whether a process that aborted said in `stderr` that it rejects its input: an
/// assertion of the target failed, or it panicked. Not so when it was the C or the
/// C++ runtime that gave up, whatever the target printed besides.
pub fn is_rejection(stderr: &str) -> bool {
    let said = Abort::find(stderr).map_or(stderr, |abort| abort.before);
    if runtime_words(said).is_some() {
        return false;
    }
    let said = said.to_ascii_lowercase();
    (said.contains("assertion") && said.contains("failed"))
        || said.contains("assert failed")
        || said.contains("panicked at")
        || said.contains("panic:")
}

/// How the lines begin that glibc and the C++ runtime print before they abort: for
/// a heap that was overrun, a call they cannot go on after.
const RUNTIME_WORDS: &[&str] = &[
    "malloc(): ",
    "malloc_consolidate(): ",
    "free(): ",
    "realloc(): ",
    "munmap_chunk(): ",
    "mremap_chunk(): ",
    "double free or corruption",
    "corrupted size vs. prev_size",
    "corrupted double-linked list",
    "Fatal glibc error: ",
    "*** Error in ",
    "pure virtual method called",
    "terminate called without an active exception",
    "terminate called recursively",
];

/// The line in `stderr` in which the C or the C++ runtime says why it ends the
/// process: `free(): invalid pointer`, `*** buffer overflow detected ***:
/// terminated`.
pub fn runtime_words(stderr: &str) -> Option<&str> {
    stderr.lines().map(str::trim_end).find(|line| {
        RUNTIME_WORDS.iter().any(|words| line.starts_with(words))
            || (line.starts_with("*** ") && line.contains(" ***: "))
    })
}

/// Whether `frame`, on top of the stack of an `abort()`, is between that call and
/// the signal, or of the check in a C library that made it.
fn leads_to_the_signal(frame: &StackFrame) -> bool {
    let function = frame.function.as_str();
    matches!(
        function,
        "abort" | "raise" | "gsignal" | "kill" | "tgkill" | "pthread_kill"
    ) || actionability::is_libc_frame(function, frame.file.as_deref())
        // A C library without debug information.
        || (frame.file.is_none() && function.starts_with("__"))
}

/// `frames` (`module+0xoffset`, as [`crate::sanitizer::unsymbolized_frames`] reads
/// them) without those of libc on top; as they are when there are no others.
pub(crate) fn from_its_caller(mut frames: Vec<String>) -> Vec<String> {
    let in_libc = |frame: &String| actionability::is_libc_frame("", Some(&format!("({frame})")));
    let own = frames.iter().position(|frame| !in_libc(frame));
    frames.drain(..own.unwrap_or(0));
    frames
}
