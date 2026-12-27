// SPDX-License-Identifier: Apache-2.0

//! Which stack overflows of the loop are one that was reported before.
//!
//! Where the stack ran out is chance, and an input that nests what a parser
//! parses takes a way of its own through the functions that call each other. The
//! ways are made of the same few calls. An overflow whose calls were all in ones
//! that were reported is no news, and it is not worth a symbolized run of its own.

use std::collections::HashMap;

const KIND: &str = "stack-overflow";

/// The calls that a crash of this `kind` has more than once on its stack, given
/// from the top: what filled it. None for another kind, and for a stack that one
/// function used up.
pub(super) fn calls<'f>(kind: &str, frames: &'f [String]) -> Vec<&'f str> {
    if kind != KIND {
        return Vec::new();
    }
    let mut calls: Vec<&str> = frames.iter().map(String::as_str).collect();
    calls.sort_unstable();
    calls
        .chunk_by(|one, other| one == other)
        .filter(|same| same.len() > 1)
        .map(|same| same[0])
        .collect()
}

/// The key under which an overflow with calls of `signature` was reported, by
/// the `keys` of the signatures seen before, when each of its calls was in one of
/// them.
pub(super) fn reported<'k>(
    signature: &str,
    keys: &'k HashMap<String, String>,
) -> Option<&'k String> {
    let (crash, calls) = signature.rsplit_once(':')?;
    if !crash.ends_with(KIND) {
        return None;
    }
    let with = |call: &str| {
        keys.iter()
            .filter_map(|(known, key)| Some((known.rsplit_once(':')?, key)))
            .filter(|((of, calls), _)| *of == crash && calls.split(',').any(|known| known == call))
            .map(|(_, key)| key)
            .min()
    };
    let mut reported = calls.split(',').map(with);
    let first = reported.next()??;
    reported.all(|key| key.is_some()).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(offsets: &[&str]) -> Vec<String> {
        offsets.iter().map(|at| format!("main+{at}")).collect()
    }

    #[test]
    fn a_recursion_is_told_by_the_calls_that_filled_the_stack() {
        let copying = frames(&["0x9", "0x1", "0x2", "0x1", "0x3", "0x1", "0x2"]);
        let parsing = frames(&["0x2", "0x1", "0x3", "0x1", "0x2", "0x1", "0x3"]);
        assert_eq!(calls(KIND, &copying), ["main+0x1", "main+0x2"]);
        let all = ["main+0x1", "main+0x2", "main+0x3"];
        assert_eq!(calls(KIND, &parsing), all);
        assert!(calls("heap-buffer-overflow", &parsing).is_empty());
        assert!(calls(KIND, &frames(&["0x1", "0x2"])).is_empty());
    }

    #[test]
    fn a_recursion_of_reported_calls_is_reported() {
        let of = |crash: &str, calls: &str| format!("unsymbolized:{crash}:{calls}");
        let overflow = "BHF-207:stack-overflow";
        let keys = HashMap::from([
            (of(overflow, "main+0x1,main+0x2"), "lists".to_owned()),
            (of(overflow, "main+0x1,main+0x3"), "objects".to_owned()),
            (of("BHF-201:heap", "main+0x4"), "copies".to_owned()),
        ]);
        let reported = |crash: &str, calls: &str| reported(&of(crash, calls), &keys).cloned();
        for (calls, key) in [
            ("main+0x2", Some("lists")),
            ("main+0x3", Some("objects")),
            ("main+0x1,main+0x2,main+0x3", Some("lists")),
            ("main+0x1,main+0x4", None),
            ("main+0x10", None),
        ] {
            assert_eq!(reported(overflow, calls).as_deref(), key, "{calls}");
        }
        assert_eq!(reported("BHF-201:heap", "main+0x4"), None);
    }
}
