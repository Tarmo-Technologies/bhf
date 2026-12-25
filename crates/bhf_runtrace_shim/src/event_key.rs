// SPDX-License-Identifier: Apache-2.0

//! What tells one event from another once the log is too large to hold them
//! all.
//!
//! bhf's oracles report one finding per rule and API, and look at an event's
//! subject (a path, a command, a name) only for a few properties. So an
//! event's *class* is its kind, its API, how the call ended, those properties
//! of its strings ([`shape`](crate::shape)) and what is known of its taint; its
//! *subject* is the strings themselves. The log needs every class, and of the
//! subjects of one class some.

use crate::seen;
use crate::shape::shape;

const START: u64 = 0x9e37_79b9_7f4a_7c15;

/// The class and the subject of an event, collected field by field while it is
/// written.
#[derive(Clone, Copy)]
pub struct EventKey {
    class: u64,
    subject: u64,
    /// The subject together with the kind of sink it reached.
    use_of_subject: u64,
    pub taint: Taint,
}

/// What is known about where an event's subject came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Taint {
    /// The event is no taint sink.
    Unchecked,
    Tainted,
    /// Untainted, and the first time the target used this subject so, as far
    /// as [`seen::Seen`] remembers.
    FirstUntainted,
    Untainted,
}

/// The kinds of sinks, the same as `SinkClass` in bhf's `auto/runtrace.rs`. bhf
/// takes a subject for a constant of the target where one kind had it
/// untainted, and only there: the hooks of two kinds ask the input different
/// questions, so a path can be untainted where it is opened and tainted where
/// it is deleted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SinkClass {
    OpenPath,
    DestructivePath,
    ProcessExec,
    NetworkEgress,
    LibraryLoad,
    SqlQuery,
}

impl EventKey {
    pub fn new(event: &[u8]) -> Self {
        Self {
            class: hash_bytes(START, event),
            subject: START,
            use_of_subject: START,
            taint: Taint::Unchecked,
        }
    }

    /// The API the event is about: one of a fixed few, so part of the class.
    pub fn api(&mut self, name: &[u8]) {
        self.class = hash_bytes(self.class, name);
    }

    pub fn string(&mut self, key: &[u8], value: &[u8]) {
        self.field(key, shape(key, value));
        self.subject = hash_bytes(self.subject, value);
    }

    /// A number: a result, an error, a descriptor. Its sign says how the call
    /// ended; its value would make every descriptor a class.
    pub fn number(&mut self, key: &[u8], value: i64) {
        self.field(key, value.signum() as u64);
    }

    pub fn null(&mut self, key: &[u8]) {
        self.field(key, 2);
    }

    /// Add to the class that the field `key` holds a value of this `sort`.
    fn field(&mut self, key: &[u8], sort: u64) {
        self.class = mix(mix(self.class, word(key)), sort);
    }

    /// Whether the subject, which reached a `sink`, was `tainted` in this
    /// execution. The answer is `false` as well for a subject the target used
    /// before without the input holding it: bhf takes such a value for one of
    /// the target's constants, and may not have seen that use, since the log
    /// does not hold every execution.
    pub fn settle_taint(&mut self, sink: SinkClass, tainted: bool) -> bool {
        seen::table().map_or(tainted, |seen| self.settle_taint_by(seen, sink, tainted))
    }

    pub fn settle_taint_by(&mut self, seen: &seen::Seen, sink: SinkClass, tainted: bool) -> bool {
        self.use_of_subject = mix(self.subject, sink as u64);
        self.taint = if tainted && !seen.was_untainted(self.use_of_subject) {
            Taint::Tainted
        } else if seen.note_untainted(self.use_of_subject) {
            Taint::FirstUntainted
        } else {
            Taint::Untainted
        };
        // A name made for one input comes once, and a constant of the target
        // again and again: the many names leave its class room for it.
        self.class = mix(self.class, self.taint as u64);
        self.taint == Taint::Tainted
    }

    pub fn class(&self) -> u64 {
        self.class
    }

    pub fn subject(&self) -> u64 {
        self.subject
    }

    pub fn use_of_subject(&self) -> u64 {
        self.use_of_subject
    }
}

/// One step of the hash: a 128-bit product folded to 64 bits.
pub fn mix(hash: u64, word: u64) -> u64 {
    let product = u128::from(hash ^ word) * 0xa076_1d64_78bd_642f_u128;
    (product as u64) ^ ((product >> 64) as u64) ^ START
}

fn hash_bytes(seed: u64, bytes: &[u8]) -> u64 {
    let hash = bytes.chunks(8).map(word).fold(seed, mix);
    mix(hash, bytes.len() as u64)
}

/// The bytes of a chunk of up to eight as one number.
fn word(chunk: &[u8]) -> u64 {
    match chunk.try_into() {
        Ok(whole) => u64::from_le_bytes(whole),
        Err(_) => chunk.iter().fold(0, |word, b| word << 8 | u64::from(*b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &[u8], result: i64) -> EventKey {
        let mut key = EventKey::new(b"open");
        key.string(b"p", path);
        key.number(b"r", result);
        key
    }

    /// Two subjects bhf's oracles would judge alike are one class, whatever
    /// descriptor or error the call returned.
    #[test]
    fn the_class_leaves_the_value_out() {
        let one = open(b"/etc/one.conf", 3);
        assert_eq!(one.class(), open(b"/srv/two.conf", 7).class());
        assert_ne!(one.subject(), open(b"/srv/two.conf", 7).subject());
        assert_ne!(one.class(), open(b"/etc/one.conf", -1).class());
        let mut other = EventKey::new(b"fopen");
        other.string(b"p", b"/etc/one.conf");
        other.number(b"r", 3);
        assert_ne!(one.class(), other.class());
        let (mut set, mut unset) = (EventKey::new(b"getenv"), EventKey::new(b"getenv"));
        set.number(b"r", 1);
        unset.null(b"r");
        assert_ne!(set.class(), unset.class());
    }

    #[test]
    fn a_property_an_oracle_looks_at_makes_another_class() {
        let plain = open(b"/etc/one.conf", 3).class();
        assert_ne!(open(b"/etc/../one.conf", 3).class(), plain);
        assert_ne!(open(b"/tmp/one.conf", 3).class(), plain);
    }

    #[test]
    fn a_subject_once_used_untainted_is_never_tainted_again() {
        let seen = seen::Seen::boxed();
        let settle = |path: &[u8], tainted| {
            let mut key = open(path, -1);
            let answer = key.settle_taint_by(&seen, SinkClass::OpenPath, tainted);
            assert_eq!(answer, key.taint == Taint::Tainted);
            key
        };
        let first = settle(b"/from/input", true);
        assert_eq!(first.taint, Taint::Tainted);
        let without = settle(b"/from/input", false);
        assert_eq!(without.taint, Taint::FirstUntainted);
        let again = settle(b"/from/input", true);
        assert_eq!(again.taint, Taint::Untainted);
        assert_eq!(settle(b"/also/from/input", true).taint, Taint::Tainted);
        let classes = [first, without, again].map(|key| key.class());
        assert!(classes[0] != classes[1] && classes[1] != classes[2] && classes[0] != classes[2]);
    }

    /// bhf keeps the constants of each kind of sink apart, and so does the
    /// shim: an open finds only a whole path in the input, a deletion a part.
    #[test]
    fn a_subject_untainted_in_one_kind_of_sink_may_be_tainted_in_another() {
        const KINDS: [SinkClass; 6] = [
            SinkClass::OpenPath,
            SinkClass::DestructivePath,
            SinkClass::ProcessExec,
            SinkClass::NetworkEgress,
            SinkClass::LibraryLoad,
            SinkClass::SqlQuery,
        ];
        for untainted in KINDS {
            let seen = seen::Seen::boxed();
            let settle = |sink, tainted| {
                open(b"/fixed/from-input", -1).settle_taint_by(&seen, sink, tainted)
            };
            settle(untainted, false);
            for sink in KINDS {
                let differs = sink != untainted;
                assert_eq!(settle(sink, true), differs, "{sink:?} after {untainted:?}");
            }
        }
    }
}
