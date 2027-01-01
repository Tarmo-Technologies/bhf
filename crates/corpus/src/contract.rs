// SPDX-License-Identifier: Apache-2.0

//! A C++26 contract (`pre`, `post`, `contract_assert`) that did not hold, as the
//! violation handler of libstdc++ prints it before it ends the process:
//!
//! ```text
//! contract violation in function int grade(int) at grades.cpp:5: x != 1
//! [assertion_kind: assert, semantic: enforce, mode: predicate_false, terminating: yes]
//! ```
//!
//! That is all there is to tell two contracts of a function apart. g++ gives the
//! checks of a function one line, and calls them by a function of its own.

use crate::sanitizer::{SanitizerReport, SourceLocation, StackFrame};

/// The kind of its report.
pub const KIND: &str = "contract-violation";

const OPENS: &str = "contract violation in function ";
const KIND_FIELD: &str = "[assertion_kind: ";

/// The report of the one in `stderr` that ended the process. One that was observed
/// did not.
pub(crate) fn parse_violation(stderr: &str) -> Option<SanitizerReport> {
    let lines: Vec<&str> = stderr.lines().collect();
    let (line, details) = lines.windows(2).rev().find_map(|pair| {
        let at = pair[0].find(OPENS)?;
        let details = pair[1].strip_prefix(KIND_FIELD)?;
        details
            .contains("terminating: yes")
            .then(|| (&pair[0][at + OPENS.len()..], details))
    })?;
    let (function, location, predicate) = split_place(line)?;
    let written = match details.split([',', ']']).next()? {
        "assert" => "contract_assert",
        kind => kind,
    };
    let check = format!("{written}({predicate})");
    Some(SanitizerReport {
        kind: KIND.to_owned(),
        rule_id: "BHF-415",
        message: format!("contract violation in {function}: {check}"),
        location: Some(location),
        check: Some(check),
        ..SanitizerReport::default()
    })
}

/// `<function> at <file>:<line>: <predicate>`, at the first place that reads so: the
/// predicate is source text, and can have any of that in it.
fn split_place(text: &str) -> Option<(&str, SourceLocation, &str)> {
    text.match_indices(" at ").find_map(|(at, separator)| {
        let place = &text[at + separator.len()..];
        place.match_indices(':').find_map(|(colon, _)| {
            let (line, predicate) = place[colon + 1..].split_once(':')?;
            let location = SourceLocation {
                file: place[..colon].to_owned(),
                line: line.parse().ok()?,
                column: None,
            };
            (colon > 0).then_some((&text[..at], location, predicate.trim()))
        })
    })
}

/// Give the function that has the contract, on top of `stack`, the contract's line in
/// place of the one g++ gives all of its checks.
pub(crate) fn place_on_stack(location: &SourceLocation, stack: &mut [StackFrame]) {
    let name = |file: &str| file.rsplit(['/', '\\']).next().map(str::to_owned);
    if let Some(frame) = stack.first_mut() {
        if frame.file.as_deref().and_then(name) == name(&location.file) {
            frame.line = Some(location.line);
        }
    }
}
