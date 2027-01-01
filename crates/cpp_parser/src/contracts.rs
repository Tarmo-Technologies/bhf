// SPDX-License-Identifier: Apache-2.0
//! C++26 function contracts: `int f(int x) pre(x > 0) post(r: r > x) { ... }`.
//!
//! The grammar does not have them, and takes one for an error that swallows the
//! function. `pre` and `post` are keywords only behind a function's declarator, so
//! that is what decides: a function, a variable or a call of that name stays.

use std::collections::BTreeSet;
use std::ops::Range;

/// `source` with each contract blanked. No byte moves and no line changes.
pub(crate) fn blank(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for contract in contracts(source) {
        for byte in &mut bytes[contract.range] {
            if !matches!(byte, b'\n' | b'\r') {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| source.to_owned())
}

/// The functions that a declaration in `source` gives a contract, without their
/// namespace or class.
pub(crate) fn functions(source: &str) -> BTreeSet<String> {
    let named = contracts(source).into_iter().map(|found| found.function);
    named.filter(|name| !name.is_empty()).collect()
}

struct Contract {
    /// From `pre` to the closing parenthesis.
    range: Range<usize>,
    /// Empty for a lambda, an operator and a specialization.
    function: String,
}

struct Token<'a> {
    text: &'a str,
    start: usize,
    /// The index of the bracket that this one opens or closes.
    pair: Option<usize>,
}

impl Token<'_> {
    fn is_word(&self) -> bool {
        self.text
            .starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
    }
}

/// What a statement or an expression has where a declaration has its type.
const NO_TYPE: [&str; 22] = [
    "return",
    "else",
    "do",
    "case",
    "goto",
    "new",
    "delete",
    "throw",
    "if",
    "while",
    "for",
    "switch",
    "catch",
    "sizeof",
    "alignof",
    "and",
    "or",
    "not",
    "xor",
    "co_return",
    "co_await",
    "co_yield",
];

fn contracts(source: &str) -> Vec<Contract> {
    let mut found: Vec<(usize, Contract)> = Vec::new();
    if !may_have_contracts(source) {
        return Vec::new();
    }
    let tokens = tokens(source);
    let text = |index: usize| tokens.get(index).map_or("", |token| token.text);
    for keyword in 0..tokens.len() {
        if !matches!(text(keyword), "pre" | "post") {
            continue;
        }
        let mut open = keyword + 1;
        while text(open) == "[" && text(open + 1) == "[" {
            open = tokens[open].pair.map_or(tokens.len(), |close| close + 1);
        }
        let Some(close) = tokens
            .get(open)
            .filter(|token| token.text == "(")
            .and_then(|t| t.pair)
        else {
            continue;
        };
        let ends_an_expression = match text(close + 1) {
            ";" | ":" => true,
            "{" | "try" | "pre" | "post" => false,
            "=" if matches!(text(close + 2), "0" | "delete" | "default") => false,
            _ => continue,
        };
        let earlier = found
            .last()
            .map(|(index, contract)| (*index, contract.function.as_str()));
        if let Some(function) = declarator_before(&tokens, keyword, ends_an_expression, earlier) {
            let range = tokens[keyword].start..tokens[close].start + 1;
            found.push((keyword, Contract { range, function }));
        }
    }
    found.into_iter().map(|(_, contract)| contract).collect()
}

/// Without this, each source would be read twice.
fn may_have_contracts(source: &str) -> bool {
    let bytes = source.as_bytes();
    ["pre", "post"].iter().any(|word| {
        source.match_indices(word).any(|(at, _)| {
            let is_word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
            let rest = source[at + word.len()..].trim_start();
            !at.checked_sub(1)
                .and_then(|before| bytes.get(before))
                .is_some_and(is_word)
                && (rest.starts_with(['(', '[']))
        })
    })
}

/// The name of the function whose declarator ends in front of the token `keyword`, past
/// its qualifiers, `noexcept`, trailing return type and `requires`, or past the contract
/// `earlier`.
fn declarator_before(
    tokens: &[Token<'_>],
    keyword: usize,
    ends_an_expression: bool,
    earlier: Option<(usize, &str)>,
) -> Option<String> {
    let mut at = keyword;
    // Read since the end: what only a `->` or a `requires` in front of it accounts for.
    let mut in_type = false;
    let mut has_reference = false;
    loop {
        at = at.checked_sub(1)?;
        match tokens[at].text {
            ")" => {
                let before = tokens[at].pair?.checked_sub(1)?;
                match tokens[before].text {
                    "noexcept" | "throw" | "__attribute__" => at = before,
                    "requires" => (at, in_type) = (before, false),
                    "decltype" => (at, in_type) = (before, true),
                    _ if in_type => return None,
                    _ => {
                        if let Some((_, function)) = earlier.filter(|(index, _)| *index == before) {
                            return Some(function.to_owned());
                        }
                        let is_expression = ends_an_expression && has_reference;
                        return declared_function(tokens, before, is_expression);
                    }
                }
            }
            "]" => at = attribute_before(tokens, at)?,
            "const" | "volatile" | "override" | "final" | "mutable" | "constexpr" | "consteval"
            | "static" | "noexcept" => {}
            "&" | "&&" => has_reference = true,
            "->" | "requires" => (in_type, has_reference) = (false, false),
            "::" | "<" | ">" | "*" | "," | "||" | "..." => in_type = true,
            _ if tokens[at].is_word() => in_type = true,
            _ => return None,
        }
    }
}

/// The start of the `[[...]]` that the token `at` closes.
fn attribute_before(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    let open = tokens[at].pair?;
    (tokens[open + 1].text == "[" && tokens[at - 1].text == "]").then_some(open)
}

/// The function that the token `name`, in front of a parameter list, declares. None when
/// that is a call, a condition or a macro. `may_be_an_expression`: with a `&` behind the
/// list, and the end of a statement behind that.
fn declared_function(
    tokens: &[Token<'_>],
    name: usize,
    may_be_an_expression: bool,
) -> Option<String> {
    let text = |index: usize| tokens[index].text;
    let is_operator = (1..=3).any(|back| back <= name && text(name - back) == "operator");
    if is_operator || matches!(text(name), "]" | ">") {
        return (!may_be_an_expression).then(String::new);
    }
    if !tokens[name].is_word() || text(name) == "constexpr" || NO_TYPE.contains(&text(name)) {
        return None;
    }
    let function = text(name).to_owned();
    let mut start = name;
    if start > 0 && text(start - 1) == "~" {
        start -= 1;
    }
    while start > 0 && text(start - 1) == "::" {
        start -= 1;
        if start > 0 && text(start - 1) == ">" {
            let mut depth = 0_i32;
            start = (0..start).rev().find(|index| {
                depth += i32::from(text(*index) == ">") - i32::from(text(*index) == "<");
                depth == 0
            })?;
        }
        if start > 0 && tokens[start - 1].is_word() && !NO_TYPE.contains(&text(start - 1)) {
            start -= 1;
        }
    }
    // Then its type, but for a constructor, which is told from a macro by its letters.
    let has_type = loop {
        let Some(before) = start.checked_sub(1) else {
            break false;
        };
        match text(before) {
            "static" | "inline" | "virtual" | "explicit" | "constexpr" | "consteval" | "friend"
            | "extern" => start = before,
            literal if literal.starts_with('"') => start = before,
            "]" => start = attribute_before(tokens, before)?,
            ";" | "{" | "}" | ":" | ")" => break false,
            "*" | "&" | "&&" | ">" if !may_be_an_expression => break true,
            word if tokens[before].is_word() && !NO_TYPE.contains(&word) => break true,
            _ => return None,
        }
    };
    let is_macro = !function.contains(|ch: char| ch.is_ascii_lowercase());
    (has_type || !(is_macro || may_be_an_expression)).then_some(function)
}

/// The tokens of `source` without its comments and its directives.
fn tokens(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut tokens: Vec<Token<'_>> = Vec::new();
    let mut opened: Vec<usize> = Vec::new();
    let mut at = 0;
    let mut at_line_start = true;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
        let length = match rest[0] {
            b'\n' => {
                at_line_start = true;
                at += 1;
                continue;
            }
            byte if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            b'#' if at_line_start => {
                at += line_length(rest);
                continue;
            }
            b'/' if rest.starts_with(b"//") => {
                at += line_length(rest);
                continue;
            }
            b'/' if rest.starts_with(b"/*") => {
                at += source[at + 2..]
                    .find("*/")
                    .map_or(rest.len(), |end| end + 4);
                continue;
            }
            quote @ (b'"' | b'\'') => quoted_length(rest, quote),
            byte if byte.is_ascii_digit() => {
                let is_part = |pair: &[u8]| {
                    is_word(pair[0]) || pair[0] == b'.' || (pair[0] == b'\'' && is_word(pair[1]))
                };
                let last = rest.len() - 1;
                rest.windows(2)
                    .position(|pair| !is_part(pair))
                    .unwrap_or(last + usize::from(is_word(rest[last]) || last == 0))
            }
            byte if is_word(byte) => {
                let word = rest
                    .iter()
                    .position(|byte| !is_word(*byte))
                    .unwrap_or(rest.len());
                let is_raw = rest[..word].ends_with(b"R") && rest.get(word) == Some(&b'"');
                if is_raw && matches!(&rest[..word], b"R" | b"LR" | b"uR" | b"UR" | b"u8R") {
                    at += word;
                    raw_string_length(&source[at..])
                } else {
                    word
                }
            }
            _ => ["...", "::", "->", "&&", "||", "=="]
                .iter()
                .find(|operator| rest.starts_with(operator.as_bytes()))
                .map_or(1, |operator| operator.len()),
        };
        at_line_start = false;
        let text = &source[at..at + length];
        let mut pair = None;
        match text {
            "(" | "[" => opened.push(tokens.len()),
            ")" | "]" => {
                let opens = if text == ")" { "(" } else { "[" };
                // One that a directive's other branch left open is not this one's.
                while let Some(open) = opened.pop() {
                    if tokens[open].text == opens {
                        pair = Some(open);
                        break;
                    }
                }
                if let Some(open) = pair {
                    tokens[open].pair = Some(tokens.len());
                }
            }
            _ => {}
        }
        tokens.push(Token {
            text,
            start: at,
            pair,
        });
        at += length;
    }
    tokens
}

/// Up to the end of the line, or of the one that the last `\` continues it on.
fn line_length(rest: &[u8]) -> usize {
    let is_end = |at: &usize| rest[*at] == b'\n' && !rest[..*at].trim_ascii_end().ends_with(b"\\");
    (0..rest.len()).find(is_end).unwrap_or(rest.len())
}

/// Of a string or character literal, which ends with its line if nothing closes it.
fn quoted_length(rest: &[u8], quote: u8) -> usize {
    let mut at = 1;
    while at < rest.len() && rest[at] != b'\n' {
        match rest[at] {
            b'\\' => at += 1,
            byte if byte == quote => return at + 1,
            _ => {}
        }
        at += 1;
    }
    at.min(rest.len())
}

/// Of the literal behind an `R`: `"delimiter(...)delimiter"`.
fn raw_string_length(rest: &str) -> usize {
    let whole = rest.find('(').and_then(|open| {
        let end = format!("){}\"", &rest[1..open]);
        Some(open + rest[open..].find(&end)? + end.len())
    });
    whole.unwrap_or(rest.len())
}
