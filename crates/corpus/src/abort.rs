// SPDX-License-Identifier: Apache-2.0

//! What the end of a process that called `abort()` comes to.
//!
//! With `handle_abort=1` a sanitizer's runtime answers SIGABRT with a report of
//! the kind `ABRT`, which says where the call was and not what it was for. That
//! the process said before, if at all:
//!
//! * A runtime that reports a failure of its own and then aborts (a Rust panic,
//!   an uncaught C++ exception, a violated C++ contract) has said what the finding
//!   is. Where it was, the C++ runtime leaves to the stack of the abort.
//! * With an assertion that fails, or a panic of its own, the target rejects its
//!   input, and there is no finding.
//! * Any other abort is a crash by SIGABRT, and its stack tells one from another.

use crate::contract;
use crate::sanitizer::{
    asan_crash_stack, parse_runtime_report, SanitizerReport, StackFrame, CPP_EXCEPTION_KIND,
    FATAL_SIGNAL_KIND,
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

    /// Its stack without the frames on top that are not the target's.
    fn stack_from(&self, not_the_targets: impl Fn(&StackFrame) -> bool) -> Vec<StackFrame> {
        let mut stack = self.stack();
        let own = stack.iter().position(|frame| !not_the_targets(frame));
        stack.drain(..own.unwrap_or(stack.len()));
        stack
    }

    /// The report it is judged to be, `None` when the target rejected its input.
    pub(crate) fn judged(&self) -> Option<SanitizerReport> {
        if let Some(mut report) = parse_runtime_report(self.before) {
            if matches!(report.kind.as_str(), CPP_EXCEPTION_KIND | contract::KIND) {
                report.stack = self.stack_from(|frame| {
                    leads_to_the_signal(frame)
                        || actionability::is_cpp_runtime_frame(&frame.function)
                });
            }
            if let (contract::KIND, Some(location)) = (report.kind.as_str(), &report.location) {
                contract::place_on_stack(location, &mut report.stack);
            }
            return Some(report);
        }
        if is_rejection(self.before) {
            return None;
        }
        Some(SanitizerReport {
            kind: FATAL_SIGNAL_KIND.to_owned(),
            rule_id: "BHF-210",
            stack: self.stack_from(leads_to_the_signal),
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

/// What glibc and the C++ runtime print before they abort: for a heap that was
/// overrun, a call they cannot go on after. Some go on, with `(fast)` or a number.
/// Whole messages, as an allocator's own trace begins like some of them:
/// `malloc(): 64 bytes`.
const RUNTIME_WORDS: &[&str] = &[
    "malloc(): corrupted top size",
    "malloc(): corrupted unsorted chunks",
    "malloc(): invalid next size",
    "malloc(): invalid next->prev_inuse",
    "malloc(): invalid size",
    "malloc(): largebin double linked list corrupted",
    "malloc(): memory corruption",
    "malloc(): mismatching next->prev_size",
    "malloc(): smallbin double linked list corrupted",
    "malloc(): unaligned fastbin chunk detected",
    "malloc(): unaligned tcache chunk detected",
    "malloc(): unsorted double linked list corrupted",
    "malloc_consolidate(): invalid chunk size",
    "malloc_consolidate(): unaligned fastbin chunk detected",
    "free(): corrupted unsorted chunks",
    "free(): double free detected in tcache",
    "free(): invalid next size",
    "free(): invalid pointer",
    "free(): invalid size",
    "free(): too many chunks detected in tcache",
    "free(): unaligned chunk detected in tcache",
    "realloc(): invalid next size",
    "realloc(): invalid old size",
    "realloc(): invalid pointer",
    "munmap_chunk(): invalid pointer",
    "mremap_chunk(): invalid pointer",
    "tcache_thread_shutdown(): unaligned tcache chunk detected",
    "break adjusted to free malloc space",
    "corrupted double-linked list",
    "corrupted size vs. prev_size",
    "double free or corruption",
    "invalid fastbin entry (free)",
    "Fatal glibc error: ",
    "pure virtual method called",
    "deleted virtual method called",
    "terminate called without an active exception",
    "terminate called recursively",
];

/// How the words of the C++ runtime end that has a line of `std::terminate()` follow.
const VIRTUAL_CALL: &str = " virtual method called";

/// How an older glibc begins, which has a backtrace and the memory map follow.
const OLDER_GLIBC: &str = "*** Error in `";

/// The words in `stderr` in which the C or the C++ runtime says why it ends the
/// process: `free(): invalid pointer`, `*** buffer overflow detected ***:
/// terminated`, a failed check of the standard library. It aborts right after them, so
/// what the process wrote last is asked.
pub fn runtime_words(stderr: &str) -> Option<&str> {
    let said = Abort::find(stderr).map_or(stderr, |abort| abort.before);
    let lines = || said.lines().map(str::trim_end);
    if let Some(error) = lines().find(|line| line.starts_with(OLDER_GLIBC)) {
        return Some(error);
    }
    let mut last = lines().rev().filter(|line| !is_about_the_abort(line));
    let words = words_of_a_runtime(last.next()?)?;
    let before = last.next().filter(|line| line.ends_with(VIRTUAL_CALL));
    Some(before.and_then(words_of_a_runtime).unwrap_or(words))
}

/// Whether `line` is what a hardened C++ standard library says of a call that would
/// have been undefined, as `_GLIBCXX_ASSERTIONS` and `_LIBCPP_HARDENING_MODE` have it:
/// `<header>:1147: <function>: Assertion '__n < this->size()' failed.`,
/// `<header>:412: libc++ Hardening assertion __n < size() failed: <why>`. A header of
/// that library says it, or it is an assertion of the target.
fn is_of_the_standard_library(line: &str) -> bool {
    let Some((place, said)) = line.split_once(": ") else {
        return false;
    };
    let in_header = place.rsplit_once(':').is_some_and(|(file, line)| {
        line.bytes().all(|byte| byte.is_ascii_digit())
            && actionability::is_cpp_stdlib_frame("", Some(file))
    });
    in_header
        && ((said.contains(": Assertion '") && said.ends_with("' failed."))
            || (said.starts_with("libc++ Hardening assertion ") || said.starts_with("assertion "))
                && said.contains(" failed: "))
}

/// Whether `line` is empty, or came after the words of the process: with what a
/// sanitizer's report begins (a rule, or `==9==` before its `ERROR:`), or what
/// qemu-user says of the signal.
fn is_about_the_abort(line: &str) -> bool {
    let is_rule = |line: &str| {
        let number = line.trim_matches('=');
        number.bytes().all(|byte| byte.is_ascii_digit())
    };
    line.is_empty()
        || (line.starts_with("==") && is_rule(line))
        || line.ends_with("Sanitizer:DEADLYSIGNAL")
        || line.starts_with("qemu: uncaught target signal ")
}

/// Those `line` ends with. The target may have printed some of a line before.
fn words_of_a_runtime(line: &str) -> Option<&str> {
    if is_of_the_standard_library(line) {
        return Some(line);
    }
    let at = RUNTIME_WORDS
        .iter()
        .find_map(|words| line.find(words))
        // `__fortify_fail`, whatever for.
        .or_else(|| {
            let at = line.find("*** ")?;
            (line[at..].contains(" ***: ") && line.ends_with("terminated")).then_some(at)
        })?;
    Some(&line[at..])
}

/// Whether `frame`, on top of the stack of an `abort()`, is between that call and
/// the signal, or of the check in a C library that made it.
fn leads_to_the_signal(frame: &StackFrame) -> bool {
    let function = without_offset(&frame.function);
    matches!(
        function,
        "abort" | "raise" | "gsignal" | "kill" | "tgkill" | "pthread_kill"
    ) || actionability::is_libc_frame(function, frame.file.as_deref())
        // A C library without debug information.
        || (frame.file.is_none() && function.starts_with("__"))
}

/// `function` as the runtime for macOS gives one without sources: `abort+0x78`.
fn without_offset(function: &str) -> &str {
    match function.rsplit_once("+0x") {
        Some((name, offset)) if offset.bytes().all(|byte| byte.is_ascii_hexdigit()) => name,
        _ => function,
    }
}

/// `frames` (`module+0xoffset`, as [`crate::sanitizer::unsymbolized_frames`] reads
/// them) without those of libc on top; as they are when there are no others.
pub(crate) fn from_its_caller(mut frames: Vec<String>) -> Vec<String> {
    let in_libc = |frame: &String| actionability::is_libc_frame("", Some(&format!("({frame})")));
    let own = frames.iter().position(|frame| !in_libc(frame));
    frames.drain(..own.unwrap_or(0));
    frames
}
