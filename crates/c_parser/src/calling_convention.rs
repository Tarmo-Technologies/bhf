// SPDX-License-Identifier: Apache-2.0
//! The attributes of a function that change how it is called (`ms_abi`, `regparm`). A
//! caller whose declaration lacks one passes the arguments where it does not look.

use std::collections::{BTreeMap, BTreeSet};

/// Of GCC and Clang. `__stdcall` and the like are not here: where one is a keyword it
/// matters for 32-bit Windows alone, and elsewhere it is an empty macro.
const CONVENTIONS: [&str; 17] = [
    "aarch64_sve_pcs",
    "aarch64_vector_pcs",
    "cdecl",
    "fastcall",
    "ms_abi",
    "pcs",
    "preserve_all",
    "preserve_most",
    "preserve_none",
    "regcall",
    "regparm",
    "sseregparm",
    "stdcall",
    "swiftcall",
    "sysv_abi",
    "thiscall",
    "vectorcall",
];

/// What the declaration of one function has to repeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallingConvention {
    /// Macros of a header, to put in front of the name.
    pub macros: Vec<String>,
    /// For `__attribute__((...))`: `ms_abi`, `regparm(3)`.
    pub attributes: Vec<String>,
}

/// The object-like macros that `source` defines as such an attribute (`EFIAPI`).
pub fn calling_convention_macros(source: &str) -> BTreeSet<String> {
    macro_bodies(source).into_keys().collect()
}

/// The calling conventions of the functions that `source` declares or defines, for
/// those that have one. `header_macros`: from the headers it includes.
pub fn calling_conventions(
    source: &str,
    header_macros: &BTreeSet<String>,
) -> BTreeMap<String, CallingConvention> {
    let own_macros = macro_bodies(source);
    let mut found = BTreeMap::new();
    let is_named = CONVENTIONS.iter().any(|name| source.contains(name))
        || header_macros
            .iter()
            .any(|name| source.contains(name.as_str()));
    let mut parser = tree_sitter::Parser::new();
    if !is_named
        || parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .is_err()
    {
        return found;
    }
    // The grammar takes a macro between the type and the name for a mistake.
    let mut prepared = crate::prepare_c_declaration_source(source).into_bytes();
    for name in own_macros.keys().chain(header_macros) {
        for (at, _) in source.match_indices(name.as_str()) {
            if is_whole_word(source, at, name) {
                prepared[at..at + name.len()].fill(b' ');
            }
        }
    }
    let Some(tree) = parser.parse(&prepared, None) else {
        return found;
    };
    let mut nodes = vec![tree.root_node()];
    while let Some(node) = nodes.pop() {
        if !matches!(node.kind(), "declaration" | "function_definition") {
            let mut cursor = node.walk();
            nodes.extend(node.children(&mut cursor));
            continue;
        }
        let declarator = node.child_by_field_name("declarator");
        let Some(declarator) = declarator.and_then(crate::find_function_declarator) else {
            continue;
        };
        let (Some(name), Some(parameters)) = (
            crate::function_identifier(declarator).and_then(|name| name.utf8_text(&prepared).ok()),
            declarator.child_by_field_name("parameters"),
        ) else {
            continue;
        };
        let start = c_stub_gen::start_with_attributes(&prepared, node.start_byte());
        let end = node
            .child_by_field_name("body")
            .map_or(node.end_byte(), |body| body.start_byte());
        let mut convention = CallingConvention::default();
        for range in [start..parameters.start_byte(), parameters.end_byte()..end] {
            for word in convention_words(source.get(range).unwrap_or_default()) {
                let (list, words) = match word {
                    Word::Attribute(attribute) => (&mut convention.attributes, vec![attribute]),
                    Word::Other(name) => match own_macros.get(name) {
                        Some(body) => (&mut convention.attributes, body.clone()),
                        None if header_macros.contains(name) => {
                            (&mut convention.macros, vec![name.to_owned()])
                        }
                        None => continue,
                    },
                };
                for word in words {
                    if !list.contains(&word) {
                        list.push(word);
                    }
                }
            }
        }
        if convention != CallingConvention::default() {
            // An attribute of an earlier declaration holds for the definition.
            let known: &mut CallingConvention = found.entry(name.to_owned()).or_default();
            known.macros.extend(convention.macros);
            known.attributes.extend(convention.attributes);
            for list in [&mut known.macros, &mut known.attributes] {
                list.sort();
                list.dedup();
            }
        }
    }
    found
}

fn is_whole_word(text: &str, at: usize, word: &str) -> bool {
    let is_part = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    let bytes = text.as_bytes();
    !bytes[..at].last().is_some_and(is_part) && !bytes.get(at + word.len()).is_some_and(is_part)
}

/// The object-like macros of `source` that are such attributes, with those.
fn macro_bodies(source: &str) -> BTreeMap<String, Vec<String>> {
    let mut macros = BTreeMap::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let define = line.trim_start().strip_prefix('#').map(str::trim_start);
        let Some(define) = define.and_then(|rest| rest.strip_prefix("define")) else {
            continue;
        };
        let mut define = define.to_owned();
        while define.ends_with('\\') {
            define.pop();
            define.push_str(lines.next().unwrap_or_default());
        }
        let Some((name, body)) = define.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        let attributes: Vec<String> = convention_words(body)
            .into_iter()
            .filter_map(|word| match word {
                Word::Attribute(attribute) => Some(attribute),
                Word::Other(_) => None,
            })
            .collect();
        if !attributes.is_empty() && !name.contains('(') {
            macros.entry(name.to_owned()).or_insert(attributes);
        }
    }
    macros
}

enum Word<'a> {
    /// One of [`CONVENTIONS`] in an attribute, with its arguments.
    Attribute(String),
    /// Outside of an attribute.
    Other(&'a str),
}

fn convention_words(text: &str) -> Vec<Word<'_>> {
    let mut words = Vec::new();
    let mut rest = text;
    // How deep in the parentheses, or the brackets, of an attribute.
    let mut depth = 0_i32;
    while let Some(first) = rest.chars().next() {
        let length = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            rest.find("*/").map_or(rest.len(), |end| end + 2)
        } else if first.is_ascii_alphabetic() || first == '_' {
            let is_part = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
            let end = rest.find(|ch| !is_part(ch)).unwrap_or(rest.len());
            let (word, behind) = rest.split_at(end);
            let name = word.trim_matches('_');
            if matches!(word, "__attribute__" | "__attribute") {
                let arguments = arguments_length(behind);
                let inner = &behind[..arguments];
                words.extend(attributes_in(inner).into_iter().map(Word::Attribute));
                end + arguments
            } else {
                if depth > 0 && CONVENTIONS.contains(&name) {
                    words.push(Word::Attribute(name.to_owned()));
                } else if depth == 0 {
                    words.push(Word::Other(word));
                }
                end
            }
        } else {
            let brackets = [("[[", 1), ("]]", -1)];
            let bracket = brackets
                .iter()
                .find(|(bracket, _)| rest.starts_with(bracket));
            depth += bracket.map_or(0, |(_, change)| *change);
            bracket.map_or(first.len_utf8(), |(bracket, _)| bracket.len())
        };
        rest = &rest[length..];
    }
    words
}

/// The conventions in the `((...))` of an attribute.
fn attributes_in(arguments: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in arguments.match_indices(|ch: char| ch.is_ascii_alphabetic() || ch == '_') {
        let is_part = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
        if arguments[..at].ends_with(is_part) {
            continue;
        }
        let word = arguments[at..]
            .split(|ch| !is_part(ch))
            .next()
            .unwrap_or_default();
        let name = word.trim_matches('_');
        if CONVENTIONS.contains(&name) {
            let behind = &arguments[at + word.len()..];
            let own: String = behind[..arguments_length(behind)]
                .split_whitespace()
                .collect();
            found.push(format!("{name}{own}"));
        }
    }
    found
}

/// Of the blanks and the balanced parentheses that `text` begins with. 0 for none.
fn arguments_length(text: &str) -> usize {
    if !text.trim_start().starts_with('(') {
        return 0;
    }
    let mut depth = 0_i32;
    let end = text.find(|ch| {
        depth += i32::from(ch == '(') - i32::from(ch == ')');
        ch == ')' && depth == 0
    });
    end.map_or(0, |end| end + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(source: &str) -> CallingConvention {
        let headers = BTreeSet::from(["EFIAPI".to_owned()]);
        calling_conventions(source, &headers)
            .remove("grade")
            .unwrap_or_default()
    }

    #[test]
    fn a_calling_convention_is_read_wherever_it_is_declared() {
        for (source, attributes) in [
            ("__attribute__((ms_abi)) int grade(int x) { return x; }", vec!["ms_abi"]),
            ("int __attribute__((cold, __ms_abi__)) grade(int x) { return x; }", vec!["ms_abi"]),
            ("int grade(int x) __attribute__((ms_abi)); int grade(int x) { return x; }", vec!["ms_abi"]),
            ("__attribute__((regparm (2), used)) char *grade(int x) { return 0; }", vec!["regparm(2)"]),
            ("__attribute__((pcs(\"aapcs\"))) int grade(int x) { return x; }", vec!["pcs(\"aapcs\")"]),
            ("[[gnu::ms_abi]] int grade(int x) { return x; }", vec!["ms_abi"]),
            ("#define API __attribute__((ms_abi))\nint API grade(int x) { return x; }", vec!["ms_abi"]),
            ("#define API __attribute__((ms_abi)) /* UEFI */\nAPI int\ngrade(int x)\n{ return x; }", vec!["ms_abi"]),
        ] {
            assert_eq!(of(source).attributes, attributes, "{source}");
        }
        let header = of("EFI_STATUS EFIAPI grade(int x) { return x; }");
        assert_eq!(header.macros, ["EFIAPI"]);
        assert!(header.attributes.is_empty());
    }

    #[test]
    fn what_is_not_the_convention_of_the_function_is_not_read() {
        for source in [
            "int grade(int x) { return x; }",
            "__attribute__((cold)) int grade(int x) { return x; }",
            "int grade(int (*f)(int) __attribute__((ms_abi))) { return f(1); }",
            "__attribute__((ms_abi)) int other(int x); int grade(int x) { return other(x); }",
            "int grade(int x) { int y(int) __attribute__((ms_abi)); return y(x); }",
            "int __stdcall grade(int x) { return x; }",
            "// __attribute__((ms_abi))\nint grade(int x) { return x; }",
            "int cdecl; int grade(int pcs) { return pcs; }",
            "#define API\nint API grade(int x) { return x; } int ms_abi;",
        ] {
            assert_eq!(of(source), CallingConvention::default(), "{source}");
        }
    }

    #[test]
    fn a_macro_for_an_attribute_is_found() {
        let source = "#define A __attribute__((ms_abi))\n# define B(x) __attribute__((ms_abi))\n\
             #define C __attribute__((cold))\n#define EFIAPI \\\n  __attribute__((ms_abi))\n";
        let found = calling_convention_macros(source);
        assert_eq!(found, BTreeSet::from(["A".to_owned(), "EFIAPI".to_owned()]));
    }
}
