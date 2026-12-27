// SPDX-License-Identifier: Apache-2.0

//! How full the runtrace log is.
//!
//! What counts is its events. bhf's C and C++ driver writes the comparisons it
//! sees to the same file, up to a megabyte in every process, and a harness that
//! crashes often starts often. bhf does not count them to the 16 MiB it reads,
//! so they take no room from the events here either.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{jsonl, seen};

/// A file smaller than that is taken for one of events only, and is not read.
pub const SMALL: u64 = 8 * 1024 * 1024;

/// The bytes of events when this process last looked, and what it wrote since.
static EVENTS: AtomicU64 = AtomicU64::new(UNKNOWN);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
const UNKNOWN: u64 = u64::MAX;
/// How much a process writes before it looks again.
const LOOK_AFTER: u64 = 64 * 1024;

/// Whether the file was a small one then.
static IS_SMALL: AtomicBool = AtomicBool::new(false);

/// About the bytes of events in the log, `None` without a log.
pub fn events() -> Option<u64> {
    let events = EVENTS.load(Ordering::Relaxed);
    let written = WRITTEN.load(Ordering::Relaxed);
    if events == UNKNOWN || written >= LOOK_AFTER {
        look()
    } else {
        Some(events + written)
    }
}

/// The bytes of events in the log now. Other processes write it too.
pub fn look() -> Option<u64> {
    let file = jsonl::log_len()?;
    let is_small = file < SMALL;
    let counted = if is_small {
        None
    } else {
        seen::table().and_then(|seen| seen.count_events(jsonl::events_behind))
    };
    let events = counted.unwrap_or(file);
    IS_SMALL.store(is_small, Ordering::Relaxed);
    EVENTS.store(events, Ordering::Relaxed);
    WRITTEN.store(0, Ordering::Relaxed);
    Some(events)
}

/// Whether the log is a small file. The comparisons of a target without the
/// driver are the shim's to record, and for them the file counts.
pub fn is_small() -> bool {
    events().is_some() && IS_SMALL.load(Ordering::Relaxed)
}

/// This process wrote `bytes` to the log.
pub fn add(bytes: usize) {
    WRITTEN.fetch_add(bytes as u64, Ordering::Relaxed);
}

/// Look again before the next answer: what is known may be old.
pub fn forget() {
    EVENTS.store(UNKNOWN, Ordering::Relaxed);
}
