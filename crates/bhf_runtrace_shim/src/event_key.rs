// SPDX-License-Identifier: Apache-2.0

//! What tells one event from another once the log is too large to hold them
//! all.
//!
//! bhf's oracles report one finding per rule and API, and look at an event's
//! subject (a path, a command, a name) only for a few properties. So an
//! event's *class* is its kind, its API, how the call ended, those properties
//! of its strings ([`shape`]) and whether it is tainted; its *subject* is the
//! strings themselves. The log needs every class, and of the subjects of one
//! class some.

use crate::seen;

const START: u64 = 0x9e37_79b9_7f4a_7c15;

/// The class and the subject of an event, collected field by field while it is
/// written.
#[derive(Clone, Copy)]
pub struct EventKey {
    class: u64,
    subject: u64,
    pub taint: Taint,
}

/// What is known about where an event's subject came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Taint {
    /// The event is no taint sink.
    Unchecked,
    Tainted,
    /// Untainted, and the first time the target used this subject so.
    FirstUntainted,
    Untainted,
}

impl EventKey {
    pub fn new(event: &[u8]) -> Self {
        Self {
            class: hash_bytes(START, event),
            subject: START,
            taint: Taint::Unchecked,
        }
    }

    /// The API the event is about: one of a fixed few, so part of the class.
    pub fn api(&mut self, name: &[u8]) {
        self.class = hash_bytes(self.class, name);
    }

    pub fn string(&mut self, key: &[u8], value: &[u8]) {
        self.field(key, u64::from(shape(value)));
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

    /// Whether the subject was `tainted` in this execution. The answer is
    /// `false` as well for a subject the target used before without the input
    /// holding it: bhf takes such a value for one of the target's constants,
    /// and may not have seen that use, since the log does not hold every
    /// execution.
    pub fn settle_taint(&mut self, tainted: bool) -> bool {
        seen::table().map_or(tainted, |seen| self.settle_taint_by(seen, tainted))
    }

    pub fn settle_taint_by(&mut self, seen: &seen::Seen, tainted: bool) -> bool {
        self.taint = if tainted && !seen.was_untainted(self.subject) {
            Taint::Tainted
        } else if seen.note_untainted(self.subject) {
            Taint::FirstUntainted
        } else {
            Taint::Untainted
        };
        let tainted = self.taint == Taint::Tainted;
        self.class = mix(self.class, u64::from(tainted));
        tainted
    }

    pub fn class(&self) -> u64 {
        self.class
    }

    pub fn subject(&self) -> u64 {
        self.subject
    }
}

const ABSOLUTE: u8 = 1;
const PARENT_DIRECTORY: u8 = 2;
const TEMPORARY_DIRECTORY: u8 = 4;
const SHELL_SYNTAX: u8 = 8;
const CONVERSION: u8 = 16;

/// The properties of a string that bhf's oracles look at: an absolute path or
/// not, a `..` component, a directory anybody may write to, shell syntax, a
/// printf conversion.
fn shape(value: &[u8]) -> u8 {
    const TEMPORARY: [&[u8]; 4] = [b"/tmp/", b"/var/tmp/", b"/dev/shm/", b"/run/user/"];
    let mut shape = 0;
    if value.first() == Some(&b'/') {
        shape |= ABSOLUTE;
        if TEMPORARY.iter().any(|dir| value.starts_with(dir)) {
            shape |= TEMPORARY_DIRECTORY;
        }
    }
    let separator = |at: Option<&u8>| matches!(at, None | Some(b'/' | b'\\'));
    for (at, byte) in value.iter().enumerate() {
        match byte {
            b'%' => shape |= CONVERSION,
            b';' | b'&' | b'|' | b'`' | b'$' | b'\n' | b'<' | b'>' => shape |= SHELL_SYNTAX,
            b'.' if value.get(at + 1) == Some(&b'.')
                && separator(value.get(at + 2))
                && separator(at.checked_sub(1).and_then(|before| value.get(before))) =>
            {
                shape |= PARENT_DIRECTORY;
            }
            _ => {}
        }
    }
    shape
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
        let plain = open(b"/etc/conf", 3).class();
        let told_apart: [&[u8]; 9] = [
            b"etc/conf",
            b"/etc/../conf",
            b"/etc/..",
            b"/tmp/conf",
            b"/etc/conf;id",
            b"/etc/`id`",
            b"/etc/$(id)",
            b"/etc/a\nb",
            b"/etc/%s",
        ];
        for path in told_apart {
            let text = String::from_utf8_lossy(path);
            assert_ne!(open(path, 3).class(), plain, "{text}");
        }
        let alike: [&[u8]; 3] = [b"/etc/a..b", b"/etc/...", b"/etc/..conf"];
        for path in alike {
            let text = String::from_utf8_lossy(path);
            assert_eq!(open(path, 3).class(), plain, "{text}");
        }
    }

    #[test]
    fn a_subject_once_used_untainted_is_never_tainted_again() {
        let seen = seen::Seen::boxed();
        let mut first = open(b"/from/input", -1);
        assert!(first.settle_taint_by(&seen, true));
        assert_eq!(first.taint, Taint::Tainted);
        let mut without = open(b"/from/input", -1);
        assert!(!without.settle_taint_by(&seen, false));
        assert_eq!(without.taint, Taint::FirstUntainted);
        assert_ne!(without.class(), first.class());
        let mut again = open(b"/from/input", -1);
        assert!(!again.settle_taint_by(&seen, true));
        assert_eq!(again.taint, Taint::Untainted);
        let mut other = open(b"/also/from/input", -1);
        assert!(other.settle_taint_by(&seen, true));
    }
}
