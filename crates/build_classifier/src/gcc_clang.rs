// SPDX-License-Identifier: Apache-2.0

use crate::BuildErrorKind;
use regex::Regex;
use std::sync::OnceLock;

pub fn classify_into(stderr: &str, hits: &mut Vec<BuildErrorKind>) {
    let lines = stderr.lines().collect::<Vec<_>>();
    for (line_index, line) in lines.iter().enumerate() {
        // Some autoconf-era portability headers do not attempt to include the
        // generated config file when it is absent. They emit `#error No
        // config.h ...` instead (libarchive's archive_platform.h), so clang has
        // no ordinary "file not found" diagnostic for the existing config
        // synthesis repair to recognize.
        if line.contains("error:") && line.contains("No config.h") {
            hits.push(BuildErrorKind::MissingHeader {
                path: "config.h".to_owned(),
            });
            continue;
        }
        if let Some((name, needs)) = missing_language_feature(&lines, line_index) {
            hits.push(BuildErrorKind::MissingLanguageFeature {
                name: name.to_owned(),
                needs: needs.to_owned(),
            });
            continue;
        }
        // A `#error` directive a build-config guard reached. clang renders the
        // directive's text verbatim (`error: "no strtoull function found"`), gcc
        // prefixes it (`error: #error "..."`). Recognized ahead of the generic
        // patterns because the text is arbitrary prose that could otherwise
        // resemble another diagnostic.
        if let Some((file, error_line, message)) = config_guard_error(line) {
            hits.push(BuildErrorKind::ConfigGuardError {
                file,
                line: error_line,
                message,
            });
            continue;
        }
        // A C++ source that uses the standard streams (`cerr << ...`,
        // `std::istream &`) without including their header, which older standard
        // libraries pulled in transitively. Reported as the missing standard name so
        // repair force-includes the real header (`<iostream>`, `<fstream>`, ...).
        // Ahead of the incomplete-type pattern, which `std::basic_istream<char>`
        // would otherwise match.
        if let Some(name) = missing_std_stream_name(line) {
            hits.push(BuildErrorKind::MissingType { name });
            continue;
        }
        // A member declared with its own class's qualification inside the class
        // (`int Widget::name();`), which only MSVC accepts by default.
        if let Some((file, error_line, member)) = extra_member_qualification(line) {
            hits.push(BuildErrorKind::ExtraQualification {
                file,
                line: error_line,
                member,
            });
            continue;
        }
        if let Some(caps) = missing_header().captures(line) {
            let path = caps
                .get(1)
                .or_else(|| caps.get(2))
                .expect("missing-header regex has a path capture")
                .as_str();
            // gcc's driver reports a spec file it cannot read (a sanitizer
            // runtime's) in the same words; no header repair can supply it.
            if !path.starts_with("cannot read spec file") {
                hits.push(BuildErrorKind::MissingHeader {
                    path: path.to_owned(),
                });
                continue;
            }
        }
        if let Some(caps) = incomplete_type().captures(line) {
            // A forward-declared-but-undefined type (pimpl idiom): "incomplete
            // type 'X'", "variable has incomplete type 'X'", or "... with
            // incomplete return type 'X'". Distinct from "unknown type name": the
            // type IS declared, just not defined in the compiled sources, so it
            // must NOT be `void *`-repaired (that redefines the forward decl).
            hits.push(BuildErrorKind::IncompleteType {
                name: caps[1].to_owned(),
            });
            continue;
        }
        if let Some(caps) = unknown_type().captures(line) {
            // #96: "unknown type name 'X'" puts X in TYPE position. An ALL_CAPS X is
            // a legacy uppercase TYPEDEF (Expat's `SCANNER`) by default, needing a
            // type/header repair — NOT a `void *` (which corrupts the declaration)
            // and NOT a macro. Only a declaration DECORATOR (jansson's `JSON_INLINE`
            // expanding to `inline`/nothing, `__EXPORT`, `WINAPI`) is defined empty
            // as a macro. Classifying deterministically here also stops the repair
            // kind from oscillating between type and macro across rounds.
            if is_type_position_decorator_macro(&caps[1]) {
                hits.push(BuildErrorKind::MissingMacro {
                    name: caps[1].to_owned(),
                    as_value: false,
                });
            } else {
                hits.push(BuildErrorKind::MissingType {
                    name: caps[1].to_owned(),
                });
            }
            continue;
        }
        if let Some(caps) = undeclared_macro().captures(line) {
            // An ALL-CAPS identifier used but undeclared is overwhelmingly a
            // build-config macro the project's build system would inject
            // (generated config.h / -D). Repair by #defining it to a benign
            // value so the TU compiles. Lower/mixed-case undeclared identifiers
            // are real symbols and fall through to the symbol/Other paths.
            hits.push(BuildErrorKind::MissingMacro {
                name: caps[1].to_owned(),
                as_value: true,
            });
            continue;
        }
        if let Some(caps) = undeclared_identifier().captures(line) {
            // When a deleted project header was the only path to a C++ standard
            // header, Clang diagnoses the qualifier rather than the actual type:
            // `use of undeclared identifier 'std'` followed by `using std::string`.
            // Preserve the qualified member from the source-context line so repair
            // can include the correct standard header.
            if &caps[1] == "std" {
                if let Some(member) = lines
                    .iter()
                    .skip(line_index + 1)
                    .take(3)
                    .find_map(|context| std_qualified_identifier().captures(context))
                {
                    hits.push(BuildErrorKind::MissingType {
                        name: format!("std::{}", &member[1]),
                    });
                    continue;
                }
            }
            // Clang++ reports a missing declaration as "use of undeclared
            // identifier" rather than C's "call to undeclared function". Only
            // promote the curated libc/POSIX function set; arbitrary lowercase
            // identifiers remain Other so variables are never stubbed as calls.
            if is_known_header_function(&caps[1]) {
                hits.push(BuildErrorKind::UndefinedSymbol {
                    name: caps[1].to_owned(),
                });
                continue;
            }
            // Clang++ uses the same diagnostic for an undeclared variable and
            // an undeclared function. Source/caret context disambiguates them:
            // only a following `name (` call expression is repairable. A
            // function-like neutral macro is sufficient for a missing inline
            // dependency helper such as LevelDB's DecodeFixed32.
            if identifier_used_as_call(&lines, line_index, &caps[1]) {
                hits.push(BuildErrorKind::MissingMacro {
                    name: caps[1].to_owned(),
                    as_value: true,
                });
                continue;
            }
            // Mixed-case project constants and typedef aliases lost with a
            // private/public header (cJSON_IsReference, bzip2's True/UChar) do
            // not match the ALL_CAPS fast path. Promote only identifiers that
            // start uppercase or use cJSON's established namespace; the repair
            // planner resolves surviving typedefs and exact duplicate #defines
            // before considering a synthesized value.
            if (caps[1].len() >= 2
                && caps[1]
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_uppercase()))
                || caps[1].starts_with("cJSON_")
            {
                hits.push(BuildErrorKind::MissingMacro {
                    name: caps[1].to_owned(),
                    as_value: true,
                });
                continue;
            }
        }
        if let Some(caps) = call_to_undeclared().captures(line) {
            // clang frontend: `call to undeclared function 'foo';
            // ISO C99 and later do not support implicit function
            // declarations`. Keep it distinct from an ld undefined reference:
            // a standalone stub cannot supply the missing call-site declaration.
            let symbol = &caps[1];
            if let Some(lib) = system_lib_for_symbol(symbol) {
                hits.push(BuildErrorKind::MissingSharedLib {
                    name: lib.to_owned(),
                });
            } else if let Some((file, line)) = diagnostic_location(line) {
                hits.push(BuildErrorKind::UndeclaredFunction {
                    name: symbol.to_owned(),
                    file,
                    line,
                });
            } else {
                // Preserve the old fallback for nonstandard compiler output that
                // omits a source location; normal clang/gcc diagnostics take the
                // location-aware arm above.
                hits.push(BuildErrorKind::UndefinedSymbol {
                    name: symbol.to_owned(),
                });
            }
            continue;
        }
        let msvc_symbol = msvc_unresolved_symbol(line);
        if let Some(symbol) = msvc_symbol.as_deref().or_else(|| {
            undefined_reference()
                .captures(line)
                .and_then(|caps| caps.get(1))
                .map(|m| m.as_str())
        }) {
            // System-library symbols (math, pthread, dl, rt) are
            // really "you forgot to link -l<lib>". Classifying these
            // as `UndefinedSymbol` would route them through the C
            // stub-gen path, which would synthesise a fake `sqrt`
            // and silently corrupt fuzz signal. Map to
            // `MissingSharedLib` instead so the upstream maintainer
            // sees "you need -lm" and the repair planner doesn't
            // stub it out.
            if let Some(lib) = system_lib_for_symbol(symbol) {
                hits.push(BuildErrorKind::MissingSharedLib {
                    name: lib.to_owned(),
                });
            } else {
                hits.push(BuildErrorKind::UndefinedSymbol {
                    name: symbol.to_owned(),
                });
            }
            continue;
        }
        if let Some(caps) = ld_cannot_find_lib().captures(line) {
            hits.push(BuildErrorKind::MissingSharedLib {
                name: caps[1].to_owned(),
            });
            continue;
        }
        if let Some(name) = msvc_missing_library(line) {
            hits.push(BuildErrorKind::MissingSharedLib { name });
            continue;
        }
        if let Some(caps) = malformed_function_body().captures(line) {
            if let Ok(line_no) = caps[2].parse::<u32>() {
                hits.push(BuildErrorKind::MalformedFunctionDecl {
                    file: caps[1].to_owned(),
                    line: line_no,
                });
                continue;
            }
        }
        if let Some(caps) = type_specifier_missing().captures(line) {
            let column = caps[3].parse::<usize>().ok();
            if let (Some(column), Some(rendered_line)) = (column, lines.get(line_index + 1)) {
                // Clang commonly renders context as `  97 | <source>`. The
                // diagnostic column is relative to `<source>`, not that gutter.
                let source_line = rendered_line
                    .split_once('|')
                    .map(|(_, source)| source.strip_prefix(' ').unwrap_or(source))
                    .unwrap_or(rendered_line);
                if let Some(name) = identifier_at_column(source_line, column) {
                    // #96: a declaration decorator, OR a CALL-LIKE/function-like
                    // macro (the name is immediately followed by `(`, e.g. libyaml's
                    // `SHIM(yaml_char_t **b_end)`), becomes an empty macro. A plain
                    // uppercase TYPEDEF in this position is left for the type/header
                    // repair path (never define-empty'd).
                    let call_like = is_macro_like(name)
                        && source_line
                            .get(column - 1 + name.len()..)
                            .is_some_and(|rest| rest.starts_with('('));
                    if is_type_position_decorator_macro(name) || call_like {
                        hits.push(BuildErrorKind::MissingMacro {
                            name: name.to_owned(),
                            as_value: false,
                        });
                        continue;
                    }
                }
            }
        }
    }
}

/// The stream objects a pre-standard source names WITHOUT `std::` (it relies on
/// `using namespace std;`). Deliberately narrower than
/// [`crate::std_stream_header`]: an unqualified `flush` or `ws` is as likely to
/// be a project function as a manipulator.
fn is_unqualified_std_stream_object(name: &str) -> bool {
    matches!(
        name,
        "cin" | "cout" | "cerr" | "clog" | "wcin" | "wcout" | "wcerr" | "wclog" | "endl"
    )
}

/// `std::basic_istream<char>` -> `std::istream`, `std::basic_ofstream<wchar_t>`
/// -> `std::wofstream`; any other spelling is returned without its template
/// arguments. Implementation namespaces (`std::__1::`, `std::__cxx11::`) are
/// dropped.
fn normalize_std_template_name(spelling: &str) -> String {
    let spelling = spelling.trim();
    let (head, args) = match spelling.split_once('<') {
        Some((head, args)) => (head.trim(), args),
        None => (spelling, ""),
    };
    let bare = head.strip_prefix("std::").unwrap_or(head);
    let bare = bare
        .strip_prefix("__1::")
        .or_else(|| bare.strip_prefix("__cxx11::"))
        .unwrap_or(bare);
    let Some(stream) = bare.strip_prefix("basic_") else {
        return format!("std::{bare}");
    };
    let wide = args.trim_start().starts_with("wchar_t");
    format!("std::{}{stream}", if wide { "w" } else { "" })
}

fn missing_std_stream_name(line: &str) -> Option<String> {
    static UNQUALIFIED: OnceLock<Regex> = OnceLock::new();
    static QUALIFIED: OnceLock<Regex> = OnceLock::new();
    static TEMPLATE: OnceLock<Regex> = OnceLock::new();
    if !line.contains("error") {
        return None;
    }
    // clang: use of undeclared identifier 'cerr'; gcc: 'cerr' was not declared
    // in this scope (gcc quotes with U+2018/U+2019 in a UTF-8 locale).
    let unqualified = UNQUALIFIED.get_or_init(|| {
        Regex::new(
            "error: (?:use of undeclared identifier ['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}]\
             |['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}] was not declared in this scope)",
        )
        .expect("regex")
    });
    if let Some(caps) = unqualified.captures(line) {
        let name = caps.get(1).or_else(|| caps.get(2))?.as_str();
        return is_unqualified_std_stream_object(name).then(|| name.to_owned());
    }
    // clang: no member named 'cout' in namespace 'std'; gcc: 'cout' is not a
    // member of 'std'.
    let qualified = QUALIFIED.get_or_init(|| {
        Regex::new(
            "error: (?:no member named ['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}] in namespace ['\u{2018}]std['\u{2019}]\
             |['\u{2018}](?:std::)?([A-Za-z_][A-Za-z0-9_]*)['\u{2019}] is not a member of ['\u{2018}]std['\u{2019}])",
        )
        .expect("regex")
    });
    if let Some(caps) = qualified.captures(line) {
        let name = format!("std::{}", caps.get(1).or_else(|| caps.get(2))?.as_str());
        return crate::std_stream_header(&name).map(|_| name);
    }
    // clang: implicit instantiation of undefined template 'std::basic_istream<char>',
    // or a stream type used by value while only <iosfwd> declared it.
    let template = TEMPLATE.get_or_init(|| {
        Regex::new(
            "error: (?:implicit instantiation of undefined template|.*incomplete (?:return )?type) \
             ['\u{2018}](?:class )?(std::[^'\u{2019}]+)['\u{2019}]",
        )
        .expect("regex")
    });
    let caps = template.captures(line)?;
    let name = normalize_std_template_name(&caps[1]);
    crate::std_stream_header(&name).map(|_| name)
}

/// Standard-library names that are also everyday words. As an undeclared
/// identifier such a name is as likely a project variable or function as the
/// `std::` one, so it counts only with more evidence.
fn is_generic_std_word(name: &str) -> bool {
    matches!(
        name,
        "map" | "set" | "list" | "queue" | "stack" | "pair" | "exception" | "ios"
    )
}

/// Standard class and function templates: a source writes them with `<`.
fn is_std_template(name: &str) -> bool {
    matches!(
        name,
        "basic_string"
            | "vector"
            | "map"
            | "multimap"
            | "set"
            | "multiset"
            | "list"
            | "deque"
            | "queue"
            | "priority_queue"
            | "stack"
            | "pair"
            | "bitset"
            | "unordered_map"
            | "unordered_multimap"
            | "unordered_set"
            | "unordered_multiset"
            | "unique_ptr"
            | "shared_ptr"
            | "weak_ptr"
            | "make_unique"
            | "make_shared"
            | "numeric_limits"
    )
}

/// See [`crate::unqualified_std_names`].
pub fn unqualified_std_names(stderr: &str) -> Vec<crate::UnqualifiedStdName> {
    static TYPE_POSITION: OnceLock<Regex> = OnceLock::new();
    static EXPRESSION: OnceLock<Regex> = OnceLock::new();
    // clang: unknown type name 'string' / no template named 'map'; gcc: 'map'
    // does not name a type / 'string' has not been declared. The third group
    // marks clang's qualified form ("no template named 'map' in namespace
    // 'widgets'"), which is not an unqualified use.
    let type_position = TYPE_POSITION.get_or_init(|| {
        Regex::new(
            "error: (?:unknown type name ['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}]\
             |no template named ['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}]( in )?\
             |['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}] (?:does not name a type|has not been declared))",
        )
        .expect("regex")
    });
    // clang: use of undeclared identifier 'cerr'; gcc: 'list' was not declared
    // in this scope.
    let expression = EXPRESSION.get_or_init(|| {
        Regex::new(
            "error: (?:use of undeclared identifier ['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}]\
             |['\u{2018}]([A-Za-z_][A-Za-z0-9_]*)['\u{2019}] was not declared in this scope)",
        )
        .expect("regex")
    });
    let lines: Vec<&str> = stderr.lines().collect();
    let mut found: Vec<crate::UnqualifiedStdName> = Vec::new();
    let mut note = |name: &str, declared: bool, as_template: bool| {
        let Some(header) = crate::std_library_header(name) else {
            return;
        };
        match found.iter_mut().find(|seen| seen.name == name) {
            Some(seen) => {
                seen.declared |= declared;
                seen.as_template |= as_template;
            }
            None => found.push(crate::UnqualifiedStdName {
                name: name.to_owned(),
                header,
                declared,
                as_template,
            }),
        }
    };
    let mut context = SourceContext::default();
    for (index, line) in lines.iter().enumerate() {
        context.read(line);
        if !line.contains("error:") || context.in_c {
            continue;
        }
        // clang's "no template named 'map'" says the source writes a template.
        let (name, type_position, no_template) = if let Some(caps) = type_position.captures(line) {
            if caps.get(3).is_some() {
                continue;
            }
            let Some(name) = caps.get(1).or_else(|| caps.get(2)).or_else(|| caps.get(4)) else {
                continue;
            };
            (name.as_str(), true, caps.get(2).is_some())
        } else if let Some(caps) = expression.captures(line) {
            let Some(name) = caps.get(1).or_else(|| caps.get(2)) else {
                continue;
            };
            (name.as_str(), false, false)
        } else {
            continue;
        };
        if crate::std_library_header(name).is_none() {
            continue;
        }
        let declared = std_declaration_named(&lines, index, name);
        let source = diagnostic_source_line(&lines, index);
        let words = source.map(unqualified_identifiers).unwrap_or_default();
        if !type_position
            && !declared
            && is_generic_std_word(name)
            && !words
                .iter()
                .any(|(word, rest)| *word == name && written_as_template_or_scope(word, rest))
        {
            continue;
        }
        let as_template = no_template
            || words
                .iter()
                .any(|(word, rest)| *word == name && written_as_template(word, rest));
        note(name, declared, as_template);
        // clang reports only `string` for `map<string, int> fields;`, gcc only
        // `map`: the other names are on the source line it prints.
        for (word, rest) in &words {
            if !is_generic_std_word(word) || written_as_template_or_scope(word, rest) {
                note(word, false, written_as_template(word, rest));
            }
        }
    }
    found
}

/// Whether the diagnostic being read is in C code: a `.c` file, or a header
/// whose include chain (`In file included from node.c:1:`, and gcc's `from
/// node.c:1:` continuation lines) passes through one. A C source's `list` or
/// `stack` is its own type, often from a header the harness lacks: a C
/// compile does not see a C++ prelude at all, and where the harness Makefile
/// compiles the `.c` file with `$(CXX)`, a prelude would bind the name to the
/// standard template instead (g++ then reports it in C++ wording). A header
/// diagnostic with no chain above it is in the code of the diagnostic before
/// it, because clang and gcc print a chain only when it changes.
#[derive(Default)]
struct SourceContext {
    in_c: bool,
    /// An include chain is printed above the next diagnostic.
    chain: bool,
    /// An entry of that chain is a `.c` file.
    chain_through_c: bool,
}

impl SourceContext {
    fn read(&mut self, line: &str) {
        if let Some(file) = include_chain_entry(line, self.chain) {
            self.chain = true;
            self.chain_through_c |= source_language(file) == Some(SourceLanguage::C);
            return;
        }
        let Some(file) = located_diagnostic_file(line) else {
            return;
        };
        let language = source_language(file);
        if std::mem::take(&mut self.chain) {
            self.in_c =
                std::mem::take(&mut self.chain_through_c) || language == Some(SourceLanguage::C);
        } else if let Some(language) = language {
            self.in_c = language == SourceLanguage::C;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SourceLanguage {
    C,
    Cxx,
}

/// The language of the source file `path` from its extension; `None` for a
/// header or anything else. `.C` is C++ to gcc and clang.
fn source_language(path: &str) -> Option<SourceLanguage> {
    let extension = std::path::Path::new(path).extension()?.to_str()?;
    match extension {
        "c" => Some(SourceLanguage::C),
        "cpp" | "cc" | "cxx" | "c++" | "cp" | "C" | "CPP" | "CXX" | "CC" | "ii" | "mm" => {
            Some(SourceLanguage::Cxx)
        }
        _ => None,
    }
}

/// The file of an include chain entry: `In file included from widget.h:4,`
/// (gcc) or `In file included from main.cpp:3:` (clang), and, while
/// `continuing` a chain, gcc's `                 from main.cpp:3:`.
fn include_chain_entry(line: &str, continuing: bool) -> Option<&str> {
    let entry = match line.strip_prefix("In file included from ") {
        Some(entry) => entry,
        None if continuing => line.trim_start().strip_prefix("from ")?,
        None => return None,
    };
    let mut file = entry.trim_end().trim_end_matches([',', ':']);
    // `path:line`, or `path:line:column`.
    for _ in 0..2 {
        match file.rsplit_once(':') {
            Some((head, tail)) if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) => {
                file = head;
            }
            _ => break,
        }
    }
    Some(file)
}

/// The file of a located diagnostic: `path:12:5: error:` (also without the
/// column, and for warnings and notes) or `path(12,5): error:`.
fn located_diagnostic_file(line: &str) -> Option<&str> {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"^(.+?)(?::\d+(?::\d+)?|\(\d+(?:,\d+)?\)) ?: (?:fatal error|error|warning|note)\b",
        )
        .expect("regex")
    })
    .captures(line)
    .and_then(|captures| captures.get(1))
    .map(|file| file.as_str())
}

/// Whether the diagnostic at `index` (or a note under it, before the next
/// error) names the `std::` declaration of `name`: clang's and gcc's "did you
/// mean 'std::string'?", clang's "'std::string' declared here", gcc's
/// "suggested alternatives: 'std::__cxx11::list'". gcc's "'std::string' is
/// defined in header '<string>'" says the header is missing, so it does not
/// count.
fn std_declaration_named(lines: &[&str], index: usize, name: &str) -> bool {
    let names_it = |line: &str| {
        ["", "__cxx11::", "__1::"].iter().any(|inline| {
            line.contains(&format!("'std::{inline}{name}'"))
                || line.contains(&format!("\u{2018}std::{inline}{name}\u{2019}"))
        })
    };
    if names_it(lines[index]) {
        return true;
    }
    lines
        .iter()
        .skip(index + 1)
        .take(12)
        .take_while(|line| !line.contains("error:"))
        .any(|line| line.contains("note:") && names_it(line) && !line.contains("defined in header"))
}

/// The source line clang and gcc print under the diagnostic at `index`: the
/// `  12 | text` form, or (older compilers) the raw line followed by a caret
/// line.
fn diagnostic_source_line<'a>(lines: &[&'a str], index: usize) -> Option<&'a str> {
    let next = lines.get(index + 1)?;
    if let Some((gutter, source)) = next.split_once('|') {
        let gutter = gutter.trim();
        if !gutter.is_empty() && gutter.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(source.strip_prefix(' ').unwrap_or(source));
        }
    }
    let caret = lines.get(index + 2)?;
    let is_caret_line = caret.contains('^')
        && caret
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, '^' | '~'));
    (is_caret_line && !next.contains(": error:") && !next.contains(": note:")).then_some(*next)
}

/// Each identifier of the source line `source` with the text after it,
/// leaving out one written qualified or as a member (`std::map`,
/// `widgets::list`, `obj.set`, `ptr->stack`) and anything in a string or
/// character literal or a `//` comment.
fn unqualified_identifiers(source: &str) -> Vec<(&str, &str)> {
    let bytes = source.as_bytes();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut identifiers = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            quote @ (b'"' | b'\'') => {
                index += 1;
                while index < bytes.len() && bytes[index] != quote {
                    index += if bytes[index] == b'\\' { 2 } else { 1 };
                }
                index += 1;
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => break,
            byte if !is_ident(byte) => {
                index += 1;
                continue;
            }
            _ => {}
        }
        let start = index;
        while index < bytes.len() && is_ident(bytes[index]) {
            index += 1;
        }
        // A number (`0x1f`, `12u`) is not an identifier.
        if bytes[start].is_ascii_digit() {
            continue;
        }
        let before = source[..start].trim_end();
        if !(before.ends_with("::") || before.ends_with('.') || before.ends_with("->")) {
            identifiers.push((&source[start..index], &source[index..]));
        }
    }
    identifiers
}

/// Whether `word`, followed by `rest` on its source line, is written as a
/// standard template (`set<int>`) or as a scope (`ios::binary`).
fn written_as_template_or_scope(word: &str, rest: &str) -> bool {
    written_as_template(word, rest) || rest.trim_start().starts_with("::")
}

/// Whether `word`, followed by `rest` on its source line, is written as a
/// standard template (`set<int>`, not `count << 2`).
fn written_as_template(word: &str, rest: &str) -> bool {
    let rest = rest.trim_start();
    rest.starts_with('<')
        && !rest.starts_with("<<")
        && !rest.starts_with("<=")
        && is_std_template(word)
}

/// clang: `f.h:136:18: error: extra qualification on member 'name'`; gcc:
/// `f.h:136:12: error: extra qualification 'Widget::' on member 'name'
/// [-fpermissive]` (with U+2018/U+2019 quotes in a UTF-8 locale).
fn extra_member_qualification(line: &str) -> Option<(String, u32, String)> {
    static R: OnceLock<Regex> = OnceLock::new();
    if !line.contains("extra qualification") {
        return None;
    }
    let caps = R
        .get_or_init(|| {
            Regex::new(
                "error: extra qualification (?:['\u{2018}][^'\u{2019}]*['\u{2019}] )?on member \
                 ['\u{2018}]([^'\u{2019}]+)['\u{2019}]",
            )
            .expect("regex")
        })
        .captures(line)?;
    let (file, error_line) = diagnostic_location(line)?;
    Some((file, error_line, caps[1].to_owned()))
}

fn identifier_at_column(line: &str, one_based_column: usize) -> Option<&str> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut index = one_based_column.saturating_sub(1).min(bytes.len() - 1);
    while index > 0 && !(bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
        index -= 1;
    }
    if !(bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
        return None;
    }
    let mut start = index;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    let mut end = index + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    std::str::from_utf8(&bytes[start..end]).ok()
}

fn identifier_used_as_call(lines: &[&str], diagnostic_index: usize, name: &str) -> bool {
    lines.iter().skip(diagnostic_index).take(4).any(|line| {
        line.match_indices(name)
            .any(|(offset, _)| line[offset + name.len()..].trim_start().starts_with('('))
    })
}

const CONTRACTS: &str = "C++26 contracts: g++ 16 or later, with --cxx-std c++26 and \
                         --cxxflags=-fcontracts";
const COROUTINES: &str = "C++20 coroutines: --cxx-std c++20 or later";

/// The keyword of a newer language, or the runtime symbol its code calls, that the
/// diagnostic at `index` says is not known, and what it needs.
fn missing_language_feature<'a>(
    lines: &[&'a str],
    index: usize,
) -> Option<(&'a str, &'static str)> {
    static UNDECLARED: OnceLock<Regex> = OnceLock::new();
    let line = lines[index];
    let undeclared = UNDECLARED.get_or_init(|| {
        Regex::new(
            "error: (?:use of undeclared identifier )?['\u{2018}]\
             (contract_assert|co_await|co_yield|co_return)['\u{2019}]",
        )
        .expect("regex")
    });
    if let Some(caps) = undeclared.captures(line) {
        let keyword = caps.get(1)?.as_str();
        let needs = if keyword == "contract_assert" {
            CONTRACTS
        } else {
            COROUTINES
        };
        return Some((keyword, needs));
    }
    // g++ 16 compiles contracts without the option that links what they call.
    const HANDLER: &str = "handle_contract_violation";
    if let Some(caps) = undefined_reference().captures(line) {
        let symbol = caps.get(1)?.as_str();
        return symbol
            .strip_prefix(HANDLER)
            .is_some_and(|rest| rest.starts_with('('))
            .then(|| (&symbol[..HANDLER.len()], CONTRACTS));
    }
    // clang takes a `pre` or a `post` for the beginning of the body. The caret is on it.
    malformed_function_body().captures(line)?;
    let caret = lines.get(index + 2)?.find('^')?;
    let specifier = lines.get(index + 1)?.get(caret..)?;
    let name = &specifier[..specifier.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?];
    let is_call = specifier[name.len()..].trim_start().starts_with(['(', '[']);
    (matches!(name, "pre" | "post") && is_call).then_some((name, CONTRACTS))
}

fn malformed_function_body() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"^(.+?):(\d+):\d+: error: expected function body after function declarator"#)
            .expect("regex")
    })
}

fn type_specifier_missing() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"^(.+?):(\d+):(\d+): error: type specifier missing"#).expect("regex")
    })
}

fn missing_header() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?:fatal )?error: (?:['"](.+?)['"] file not found|(.+?): No such file or directory)"#,
        )
        .expect("regex")
    })
}

fn incomplete_type() -> &'static Regex {
    // Matches clang/gcc's several spellings for a forward-declared-but-undefined
    // type, capturing the type name: "incomplete type 'X'", "variable has
    // incomplete type 'X'", "field has incomplete type 'X'", "... with
    // incomplete return type 'X'". A leading `class`/`struct`/`enum` keyword the
    // compiler sometimes prints before the name is stripped.
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"error: .*incomplete (?:return )?type '(?:(?:class|struct|enum|union) )?(.+?)'"#,
        )
        .expect("regex")
    })
}

fn unknown_type() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"error: unknown type name '(.+?)'"#).expect("regex"))
}

/// The symbol an MSVC-style linker reports unresolved: link.exe's
/// `error LNK2019: unresolved external symbol NAME referenced in function F`
/// (or `LNK2001`), and lld-link's `error: undefined symbol: NAME`. A C++
/// symbol comes as `"int __cdecl ns::f(int)" (?f@ns@@YAHH@Z)` from link.exe
/// and unquoted (`int __cdecl ns::f(int)`) from lld-link, which also prefixes
/// an import with `__declspec(dllimport) `; it is named like GNU ld's
/// demangled form, `ns::f(int)`, with `(void)` as `()`.
pub fn msvc_unresolved_symbol(line: &str) -> Option<String> {
    let line = line.trim_end_matches('\r');
    let (rest, lld) = if let Some((_, rest)) = line.split_once("unresolved external symbol ") {
        if !(line.contains("LNK2019") || line.contains("LNK2001")) {
            return None;
        }
        (rest, false)
    } else if let Some((head, rest)) = line.split_once("error: undefined symbol: ") {
        if !head.contains("lld-link") {
            return None;
        }
        (rest, true)
    } else {
        return None;
    };
    let rest = rest.trim();
    let without_import = |text: &str| -> String {
        text.trim()
            .strip_prefix("__declspec(dllimport) ")
            .unwrap_or(text.trim())
            .to_owned()
    };
    if let Some(quoted) = rest.strip_prefix('"') {
        let signature = quoted.split('"').next()?;
        return Some(cpp_symbol_name(&without_import(signature)));
    }
    if lld {
        // The rest of the line is the whole (demangled) symbol.
        let symbol = without_import(rest);
        return (!symbol.is_empty()).then(|| cpp_symbol_name(&symbol));
    }
    let symbol = rest.split_whitespace().next()?;
    Some(symbol.to_owned())
}

/// `public: int __cdecl ns::Widget::size(void)const` -> `ns::Widget::size()`.
fn cpp_symbol_name(signature: &str) -> String {
    let Some(open) = signature.find('(') else {
        return signature
            .rsplit(char::is_whitespace)
            .next()
            .unwrap_or(signature)
            .to_owned();
    };
    let close = signature.rfind(')').unwrap_or(signature.len() - 1);
    let head = &signature[..open];
    let name = head.rsplit(char::is_whitespace).next().unwrap_or(head);
    let params = signature[open + 1..close].trim();
    let params = if params == "void" { "" } else { params };
    format!("{name}({params})")
}

fn undefined_reference() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"undefined reference to `(.+?)'"#).expect("regex"))
}

fn call_to_undeclared() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"call to undeclared (?:library )?function '(.+?)'"#).expect("regex")
    })
}

/// Recognize a `#error` directive diagnostic and return `(file, line, message)`.
///
/// Two spellings: gcc keeps the directive (`error: #error "text"`), clang prints
/// only the operand (`error: "text"`). The clang form is matched on the operand
/// being a QUOTED string — an ordinary diagnostic starts with a bare word or a
/// single-quoted identifier, never a double quote — so this cannot swallow one.
fn config_guard_error(line: &str) -> Option<(String, u32, String)> {
    let (file, error_line) = diagnostic_location(line)?;
    let message = line.split("error:").nth(1)?.trim();
    let message = match message.strip_prefix("#error") {
        Some(rest) => rest.trim(),
        // Exactly one quoted run, spanning the whole operand. GNAT reports
        // `"To_String" not declared in "Legacy"`, which also starts and ends with a
        // quote — counting them keeps that (and any other prose diagnostic naming
        // two quoted things) out.
        None if message.starts_with('"')
            && message.ends_with('"')
            && message.matches('"').count() == 2 =>
        {
            message
        }
        None => return None,
    };
    let message = message.trim_matches('"').trim();
    (!message.is_empty()).then(|| (file, error_line, message.to_owned()))
}

fn diagnostic_location(line: &str) -> Option<(String, u32)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let captures = R
        .get_or_init(|| Regex::new(r#"^(.+):(\d+):\d+: (?:fatal )?error:"#).expect("regex"))
        .captures(line)?;
    Some((captures[1].to_owned(), captures[2].parse().ok()?))
}

/// True when a name has the shape of a preprocessor macro: only ALL-CAPS
/// letters, digits and underscores, at least two chars, with at least one
/// uppercase letter. Leading underscores are allowed — reserved-identifier
/// linkage/visibility macros (`__EXPORT`, `__BEGIN_DECLS`, `__WEAK`) are
/// pervasive in embedded C/C++ (PX4, NuttX, HALs) and, in type position, must be
/// defined-empty rather than typedef'd to `void *`. A lowercase letter anywhere
/// (`widget_t`, `_MyType`) means it's a real type, not a macro.
fn is_macro_like(name: &str) -> bool {
    name.len() >= 2
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && name.chars().any(|c| c.is_ascii_uppercase())
}

/// #96: within a TYPE-position diagnostic ("unknown type name 'X'" / "type
/// specifier missing"), decide whether an ALL_CAPS `X` is a declaration DECORATOR
/// macro (`JSON_INLINE`, `__EXPORT`, `WINAPI` — it expands to a qualifier and must
/// be defined EMPTY) versus a legacy uppercase TYPEDEF (Expat's `SCANNER`,
/// `XML_Bool` — a real type needing a type/header repair).
///
/// The compiler already told us `X` is in TYPE position, so an unknown `X` there is
/// a typedef by DEFAULT; blindly calling every ALL_CAPS type-position name a macro
/// corrupts the declaration and oscillates the repair kind across rounds (a
/// type-header repair one round, a macro the next). Only decorator-SHAPED names —
/// reserved-identifier macros (leading `_`) or names carrying a decl-spec /
/// calling-convention / attribute word — route to a macro here.
fn is_type_position_decorator_macro(name: &str) -> bool {
    if !is_macro_like(name) {
        // A lower/mixed-case name in type position (`widget_t`, `_MyType`) is a
        // real type, never a macro.
        return false;
    }
    // Reserved-identifier macros (`__EXPORT`, `__BEGIN_DECLS`, `__WEAK`) are
    // pervasive linkage/visibility decorators in embedded C/C++ HALs (PX4/NuttX).
    if name.starts_with('_') {
        return true;
    }
    // A decl-spec / calling-convention / attribute word anywhere in the name marks
    // it as a decorator that expands to a qualifier, not the type itself.
    const DECORATOR_WORDS: &[&str] = &[
        "INLINE",
        "FORCEINLINE",
        "NOINLINE",
        "EXPORT",
        "IMPORT",
        "EXTERN",
        "DLLEXPORT",
        "DLLIMPORT",
        "DECLSPEC",
        "VISIBILITY",
        "CDECL",
        "STDCALL",
        "FASTCALL",
        "THISCALL",
        "WINAPI",
        "APIENTRY",
        "CALLBACK",
        "PASCAL",
        "ATTRIBUTE",
        "DEPRECATED",
        "NORETURN",
        "NODISCARD",
        "NOEXCEPT",
        "NOTHROW",
        "RESTRICT",
        "DECLS",
    ];
    name.split('_').any(|word| DECORATOR_WORDS.contains(&word))
}

fn undeclared_macro() -> &'static Regex {
    // Only ALL-CAPS identifiers (>= 2 chars, leading letter) — the shape of a
    // preprocessor constant — so real undeclared functions/variables are left
    // to the symbol/Other classifiers.
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"error: use of undeclared identifier '([A-Z][A-Z0-9_]+)'"#).expect("regex")
    })
}

fn undeclared_identifier() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"error: use of undeclared identifier '([A-Za-z_][A-Za-z0-9_]*)'"#)
            .expect("regex")
    })
}

fn std_qualified_identifier() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"\bstd::([A-Za-z_][A-Za-z0-9_]*)"#).expect("regex"))
}

fn is_known_header_function(name: &str) -> bool {
    matches!(
        name,
        "htons"
            | "htonl"
            | "ntohs"
            | "ntohl"
            | "stricmp"
            | "strcmpi"
            | "strnicmp"
            | "strncmpi"
            | "wcslen"
            | "true"
            | "false"
    )
}

fn ld_cannot_find_lib() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"cannot find -l([^\s:]+)").expect("regex"))
}

/// The library an MSVC-style linker could not open, as the `<name>` of the
/// `-l<name>` that asked for it: lld-link's `could not open '<dir>/<name>.lib':
/// no such file or directory` and link.exe's `LNK1181: cannot open input file
/// '<name>.lib'`. Any other file it could not open (an object) is no library.
fn msvc_missing_library(line: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let caps = R
        .get_or_init(|| {
            Regex::new(r"(?:could not open|LNK1181: cannot open input file) '([^']+)'")
                .expect("regex")
        })
        .captures(line)?;
    let file = caps[1].rsplit(['/', '\\']).next()?;
    let name = file.strip_suffix(".lib")?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// Map a libc/system symbol back to the `-l<name>` that defines it.
/// Only covers the system libraries gcc/clang ship in a default
/// Linux toolchain — anything else stays an `UndefinedSymbol`.
fn system_lib_for_symbol(symbol: &str) -> Option<&'static str> {
    // libm (-lm). Includes the bsd-style suffixed forms gcc emits
    // for IEEE 754 variants.
    const MATH: &[&str] = &[
        "acos",
        "acosf",
        "acosh",
        "acoshf",
        "asin",
        "asinf",
        "asinh",
        "asinhf",
        "atan",
        "atanf",
        "atan2",
        "atan2f",
        "atanh",
        "atanhf",
        "cbrt",
        "cbrtf",
        "ceil",
        "ceilf",
        "copysign",
        "copysignf",
        "cos",
        "cosf",
        "cosh",
        "coshf",
        "erf",
        "erfc",
        "exp",
        "expf",
        "exp2",
        "exp2f",
        "expm1",
        "expm1f",
        "fabs",
        "fabsf",
        "floor",
        "floorf",
        "fmod",
        "fmodf",
        "frexp",
        "hypot",
        "hypotf",
        "ldexp",
        "lgamma",
        "log",
        "logf",
        "log10",
        "log10f",
        "log1p",
        "log2",
        "log2f",
        "modf",
        "pow",
        "powf",
        "round",
        "roundf",
        "scalbn",
        "sin",
        "sinf",
        "sinh",
        "sinhf",
        "sqrt",
        "sqrtf",
        "tan",
        "tanf",
        "tanh",
        "tanhf",
        "tgamma",
        "trunc",
        "truncf",
    ];
    const PTHREAD: &[&str] = &[
        "pthread_create",
        "pthread_join",
        "pthread_detach",
        "pthread_cancel",
        "pthread_mutex_init",
        "pthread_mutex_destroy",
        "pthread_mutex_lock",
        "pthread_mutex_unlock",
        "pthread_mutex_trylock",
        "pthread_cond_init",
        "pthread_cond_destroy",
        "pthread_cond_wait",
        "pthread_cond_signal",
        "pthread_cond_broadcast",
        "pthread_rwlock_init",
        "pthread_rwlock_rdlock",
        "pthread_rwlock_wrlock",
        "pthread_rwlock_unlock",
        "pthread_key_create",
        "pthread_getspecific",
        "pthread_setspecific",
        "pthread_once",
        "pthread_barrier_init",
        "pthread_barrier_wait",
        "pthread_barrier_destroy",
    ];
    const DL: &[&str] = &["dlopen", "dlsym", "dlclose", "dlerror", "dladdr", "dlmopen"];
    const RT: &[&str] = &[
        "clock_gettime",
        "clock_settime",
        "clock_getres",
        "clock_nanosleep",
        "shm_open",
        "shm_unlink",
        "mq_open",
        "mq_close",
        "mq_unlink",
        "mq_send",
        "mq_receive",
        "timer_create",
        "timer_delete",
        "timer_settime",
        "timer_gettime",
        "aio_read",
        "aio_write",
        "aio_error",
        "aio_return",
    ];
    if MATH.contains(&symbol) {
        Some("m")
    } else if PTHREAD.contains(&symbol) {
        Some("pthread")
    } else if DL.contains(&symbol) {
        Some("dl")
    } else if RT.contains(&symbol) {
        Some("rt")
    } else {
        None
    }
}
