// SPDX-License-Identifier: Apache-2.0

//! Structural parser for the native Go fuzzing lane (M3.3).
//!
//! Mirrors the other tree-sitter parsers: extracts the function shapes the ranker
//! (`target_rank::go_rank`) needs — name, 1-based line, package, exported-ness
//! (Go capitalizes exported identifiers), whether it is a method (has a receiver),
//! and typed parameters. Go is statically typed, so — like C/Rust — the harness
//! generator decodes by the parameter's declared type.

use thiserror::Error;

/// One parameter of a Go function: binding name and declared type spelling.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoParam {
    pub name: String,
    /// Type spelling, whitespace-collapsed (`[]byte`, `string`, `int`, `*Foo`).
    pub ty: String,
}

/// A Go function or method declaration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoFunc {
    pub name: String,
    /// 1-based line of `func`.
    pub line: u32,
    /// Owning package (from the `package` clause).
    pub package: String,
    /// Exported = the name begins with an uppercase letter (Go visibility). Only
    /// exported funcs are callable from a separate harness package.
    pub is_exported: bool,
    /// `true` for a method (has a receiver) — needs a receiver value to call.
    pub is_method: bool,
    /// Receiver type spelling for a method (`*Decoder` / `Decoder`), else `None`.
    pub receiver_type: Option<String>,
    pub params: Vec<GoParam>,
    /// Result spelling as written (`*Decoder`, `Decoder`, `(Decoder, error)`), or
    /// `None` for a function that returns nothing.
    ///
    /// Carried so a CONSTRUCTOR can be told from any other no-arg function: the
    /// harness builds a method's receiver from a sibling `func NewT() *T` rather
    /// than demanding `--force` and a zero value, and without the result there is
    /// nothing to match `T` against.
    pub returns: Option<String>,
}

/// A Go type declaration's syntax relevant to a conservative JSON decoder.
/// `fields` is present only for a struct whose fields are all explicit and
/// parsed successfully; embedded fields and non-struct underlying types are
/// represented without a field list and need separate treatment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoDataType {
    pub name: String,
    pub underlying_type: String,
    pub fields: Option<Vec<GoDataField>>,
}

/// One explicitly named struct field. Visibility is retained so callers can
/// reject structs encoding/json cannot safely populate from another package.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoDataField {
    pub name: String,
    pub ty: String,
    pub is_exported: bool,
    /// Key accepted by encoding/json; an unsupported tag rejects the struct.
    pub json_name: String,
}

#[derive(Debug, Error)]
pub enum GoParseError {
    #[error("failed to load the Go grammar")]
    Grammar,
    #[error("tree-sitter failed to parse the source")]
    Parse,
}

const MAX_DEPTH: usize = 250;

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn node_text<'a>(node: tree_sitter::Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

/// Parse all function + method declarations from one Go source file.
pub fn parse_go_functions(source: &str) -> Result<Vec<GoFunc>, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    let bytes = source.as_bytes();
    let package = find_package(tree.root_node(), bytes).unwrap_or_else(|| "main".to_owned());
    let mut out = Vec::new();
    collect(tree.root_node(), bytes, &package, 0, &mut out);
    Ok(out)
}

/// Return the package clause so multi-file inspection cannot mix declarations
/// from a different package in the same directory.
pub fn parse_go_package(source: &str) -> Result<String, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    find_package(tree.root_node(), source.as_bytes()).ok_or(GoParseError::Parse)
}

/// Parse package-local type declarations, retaining only syntax and never
/// resolving imports or guessing runtime behavior. This deliberately does not
/// assert that a type is safe for a harness; callers must recursively validate
/// each field and reject methods/lifecycle-bearing types as appropriate.
pub fn parse_go_data_types(source: &str) -> Result<Vec<GoDataType>, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    collect_data_types(tree.root_node(), bytes, 0, &mut out);
    Ok(out)
}

fn collect_data_types(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    depth: usize,
    out: &mut Vec<GoDataType>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "type_spec" {
            if let Some(name_node) = child.child_by_field_name("name") {
                if let Some(type_node) = child.child_by_field_name("type") {
                    let name = node_text(name_node, bytes).to_owned();
                    let underlying_type = collapse_ws(node_text(type_node, bytes));
                    let fields = (type_node.kind() == "struct_type")
                        .then(|| parse_struct_fields(type_node, bytes))
                        .flatten();
                    out.push(GoDataType {
                        name,
                        underlying_type,
                        fields,
                    });
                }
            }
        }
        collect_data_types(child, bytes, depth + 1, out);
    }
}

fn parse_struct_fields(
    struct_node: tree_sitter::Node<'_>,
    bytes: &[u8],
) -> Option<Vec<GoDataField>> {
    let fields_node = struct_node
        .children(&mut struct_node.walk())
        .find(|child| child.kind() == "field_declaration_list")?;
    let mut fields = Vec::new();
    let mut cursor = fields_node.walk();
    for declaration in fields_node.children(&mut cursor) {
        if declaration.kind() != "field_declaration" {
            continue;
        }
        let field_type = declaration.child_by_field_name("type")?;
        let ty = collapse_ws(node_text(field_type, bytes));
        let names: Vec<_> = declaration
            .children(&mut declaration.walk())
            .filter(|child| child.kind() == "field_identifier")
            .collect();
        // Embedded fields have no explicit field_identifier and can bring in
        // promoted methods or unexported state. Fail closed for this struct.
        if names.is_empty() {
            return None;
        }
        for name_node in names {
            let name = node_text(name_node, bytes).to_owned();
            let is_exported = name.chars().next().is_some_and(char::is_uppercase);
            let json_name = match declaration.child_by_field_name("tag") {
                Some(tag) => parse_json_field_name(node_text(tag, bytes), &name)?,
                None => default_json_field_name(&name),
            };
            fields.push(GoDataField {
                name,
                ty: ty.clone(),
                is_exported,
                json_name,
            });
        }
    }
    Some(fields)
}

fn default_json_field_name(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_lowercase(), chars.as_str()),
        None => String::new(),
    }
}

fn parse_json_field_name(tag: &str, field_name: &str) -> Option<String> {
    // Go's reflect.StructTag format permits multiple space-separated keys. The
    // generated decoder only needs the JSON key, and rejects options that
    // change the expected value shape (notably `,string`).
    let raw = tag.strip_prefix('`')?.strip_suffix('`')?;
    let Some(json) = raw
        .split_whitespace()
        .find_map(|part| part.strip_prefix("json:"))
    else {
        return Some(default_json_field_name(field_name));
    };
    let value = json.strip_prefix('"')?.strip_suffix('"')?;
    let mut parts = value.split(',');
    let name = parts.next()?;
    if name == "-" || name.contains('\\') || name.chars().any(char::is_control) {
        return None;
    }
    for option in parts {
        if !matches!(option, "omitempty" | "omitzero") {
            return None;
        }
    }
    Some(if name.is_empty() {
        default_json_field_name(field_name)
    } else {
        name.to_owned()
    })
}

fn find_package(root: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        if child.kind() == "package_clause" {
            return child
                .children(&mut child.walk())
                .find(|c| c.kind() == "package_identifier")
                .map(|c| node_text(c, bytes).to_owned());
        }
    }
    None
}

fn collect(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    package: &str,
    depth: usize,
    out: &mut Vec<GoFunc>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if let Some(f) = parse_function(child, bytes, package, false) {
                    out.push(f);
                }
            }
            "method_declaration" => {
                if let Some(f) = parse_function(child, bytes, package, true) {
                    out.push(f);
                }
            }
            _ => {}
        }
    }
}

fn parse_function(
    func: tree_sitter::Node<'_>,
    bytes: &[u8],
    package: &str,
    is_method: bool,
) -> Option<GoFunc> {
    let name_node = func
        .children(&mut func.walk())
        .find(|c| matches!(c.kind(), "identifier" | "field_identifier"))?;
    let name = node_text(name_node, bytes).to_owned();
    if name.is_empty() {
        return None;
    }
    let line = func.start_position().row as u32 + 1;
    let is_exported = name.chars().next().is_some_and(|c| c.is_uppercase());

    // For a method, the FIRST parameter_list is the receiver, the SECOND is params.
    // For a function, the FIRST parameter_list is params.
    let param_lists: Vec<tree_sitter::Node<'_>> = func
        .children(&mut func.walk())
        .filter(|c| c.kind() == "parameter_list")
        .collect();
    let (receiver_type, params_node) = if is_method {
        let recv = param_lists.first().and_then(|pl| receiver_type(*pl, bytes));
        (recv, param_lists.get(1).copied())
    } else {
        (None, param_lists.first().copied())
    };

    let params = params_node
        .map(|pl| parse_params(pl, bytes))
        .unwrap_or_default();

    // tree-sitter-go puts the result — a bare type, or a parameter_list for a
    // multi-value return — in the `result` field.
    let returns = func
        .child_by_field_name("result")
        .map(|node| node_text(node, bytes).trim().to_owned())
        .filter(|text| !text.is_empty());

    Some(GoFunc {
        name,
        line,
        package: package.to_owned(),
        is_exported,
        is_method,
        receiver_type,
        params,
        returns,
    })
}

fn receiver_type(pl: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    let decl = pl
        .children(&mut pl.walk())
        .find(|c| c.kind() == "parameter_declaration")?;
    decl.children(&mut decl.walk())
        .find(|c| is_type_node(c.kind()))
        .map(|t| collapse_ws(node_text(t, bytes)))
}

fn parse_params(pl: tree_sitter::Node<'_>, bytes: &[u8]) -> Vec<GoParam> {
    let mut out = Vec::new();
    let mut cursor = pl.walk();
    for decl in pl.children(&mut cursor) {
        if decl.kind() != "parameter_declaration" {
            continue;
        }
        let names: Vec<String> = decl
            .children(&mut decl.walk())
            .filter(|c| c.kind() == "identifier")
            .map(|c| node_text(c, bytes).to_owned())
            .collect();
        let ty = decl
            .children(&mut decl.walk())
            .find(|c| is_type_node(c.kind()))
            .map(|t| collapse_ws(node_text(t, bytes)))
            .unwrap_or_default();
        if names.is_empty() {
            if !ty.is_empty() {
                out.push(GoParam {
                    name: format!("a{}", out.len()),
                    ty,
                });
            }
        } else {
            for n in names {
                out.push(GoParam {
                    name: n,
                    ty: ty.clone(),
                });
            }
        }
    }
    out
}

fn is_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "type_identifier"
            | "slice_type"
            | "array_type"
            | "pointer_type"
            | "map_type"
            | "qualified_type"
            | "interface_type"
            | "channel_type"
            | "function_type"
            | "generic_type"
            | "struct_type"
            | "variadic_parameter_declaration"
    )
}

/// A Go native fuzz test: a top-level `func FuzzXxx(f *testing.F)` in a
/// `_test.go` file, the entry point `go test -fuzz` runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GoFuzzTest {
    pub name: String,
    /// 1-based line of `func`.
    pub line: u32,
    /// The file's package (`parser`, or `parser_test` for an external test).
    pub package: String,
}

/// Whether `name` is a fuzz test's name as `go test` reads it: `Fuzz`, or
/// `Fuzz` followed by anything but a lowercase letter (`FuzzParse`,
/// `Fuzz_parse`; not `Fuzzy`).
fn is_fuzz_test_name(name: &str) -> bool {
    name.strip_prefix("Fuzz")
        .is_some_and(|rest| !rest.chars().next().is_some_and(char::is_lowercase))
}

/// The local name the file gives the standard `testing` package: `testing`,
/// its alias, or `.` for a dot import. `None` when the file does not import it.
fn testing_import_name(root: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    import_specs(root, bytes)
        .into_iter()
        .find(|(_, path, _)| path == "testing")
        .map(|(name, _, _)| name.unwrap_or_else(|| "testing".to_owned()))
}

/// Every import spec of the file: (local name, unquoted path, the path
/// literal's byte range).
fn import_specs(
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
) -> Vec<(Option<String>, String, std::ops::Range<usize>)> {
    let mut specs = Vec::new();
    let mut cursor = root.walk();
    for decl in root.children(&mut cursor) {
        if decl.kind() != "import_declaration" {
            continue;
        }
        let mut stack = vec![decl];
        while let Some(node) = stack.pop() {
            if node.kind() == "import_spec" {
                let Some(path) = node.child_by_field_name("path") else {
                    continue;
                };
                let literal = node_text(path, bytes);
                let unquoted = literal
                    .strip_prefix(['"', '`'])
                    .and_then(|rest| rest.strip_suffix(['"', '`']))
                    .unwrap_or(literal)
                    .to_owned();
                let name = node
                    .child_by_field_name("name")
                    .map(|name| node_text(name, bytes).to_owned());
                specs.push((name, unquoted, path.byte_range()));
                continue;
            }
            let mut inner = node.walk();
            stack.extend(node.children(&mut inner));
        }
    }
    specs.sort_by_key(|(_, _, range)| range.start);
    specs
}

/// Parse the native fuzz tests a Go test file declares: each top-level,
/// non-generic `func FuzzXxx(f *testing.F)` with no result, `testing` being
/// whatever the file imports the standard package as.
pub fn parse_go_fuzz_tests(source: &str) -> Result<Vec<GoFuzzTest>, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    let root = tree.root_node();
    let bytes = source.as_bytes();
    let Some(testing) = testing_import_name(root, bytes) else {
        return Ok(Vec::new());
    };
    let fuzz_type = if testing == "." {
        "*F".to_owned()
    } else {
        format!("*{testing}.F")
    };
    let package = find_package(root, bytes).unwrap_or_else(|| "main".to_owned());
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for func in root.children(&mut cursor) {
        if func.kind() != "function_declaration"
            || func.child_by_field_name("type_parameters").is_some()
            || func.child_by_field_name("result").is_some()
        {
            continue;
        }
        let Some(name) = func
            .child_by_field_name("name")
            .map(|name| node_text(name, bytes))
        else {
            continue;
        };
        if !is_fuzz_test_name(name) {
            continue;
        }
        let Some(params) = func.child_by_field_name("parameters") else {
            continue;
        };
        let decls: Vec<_> = params
            .children(&mut params.walk())
            .filter(|child| {
                matches!(
                    child.kind(),
                    "parameter_declaration" | "variadic_parameter_declaration"
                )
            })
            .collect();
        let [decl] = decls.as_slice() else {
            continue;
        };
        let names = decl
            .children(&mut decl.walk())
            .filter(|child| child.kind() == "identifier")
            .count();
        let ty = decl
            .child_by_field_name("type")
            .map(|ty| collapse_ws(node_text(ty, bytes)))
            .unwrap_or_default();
        if decl.kind() != "parameter_declaration" || names > 1 || ty != fuzz_type {
            continue;
        }
        out.push(GoFuzzTest {
            name: name.to_owned(),
            line: func.start_position().row as u32 + 1,
            package: package.clone(),
        });
    }
    Ok(out)
}

/// The import paths of a Go source file, in source order.
pub fn parse_go_imports(source: &str) -> Result<Vec<String>, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    Ok(import_specs(tree.root_node(), source.as_bytes())
        .into_iter()
        .map(|(_, path, _)| path)
        .collect())
}

/// `source` with its import of the standard `testing` package pointed at
/// `replacement` instead, keeping the local name it is imported under and
/// every line where it was, or `None` when the file does not import
/// `testing`. The replacement package must be named `testing` for an import
/// without an alias to keep resolving.
pub fn rewrite_testing_import(source: &str, replacement: &str) -> Option<String> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_go::LANGUAGE.into()).ok()?;
    let tree = parser.parse(source, None)?;
    let (_, _, range) = import_specs(tree.root_node(), source.as_bytes())
        .into_iter()
        .find(|(_, path, _)| path == "testing")?;
    let mut out = String::with_capacity(source.len() + replacement.len());
    out.push_str(&source[..range.start]);
    out.push('"');
    out.push_str(replacement);
    out.push('"');
    out.push_str(&source[range.end..]);
    Some(out)
}

/// Count tree-sitter ERROR nodes.
pub fn count_parse_errors(source: &str) -> usize {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .is_err()
    {
        return usize::MAX;
    }
    let Some(tree) = parser.parse(source, None) else {
        return usize::MAX;
    };
    let mut count = 0;
    walk_errors(tree.root_node(), &mut count);
    count
}

fn walk_errors(node: tree_sitter::Node<'_>, count: &mut usize) {
    if node.is_error() || node.is_missing() {
        *count += 1;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_errors(child, count);
    }
}

/// Mine string- and number-like source literals into fuzzing-dictionary tokens
/// (magic values that gate `==`/`switch` comparisons). Mirrors the C/C++ lanes so
/// the Go lane no longer fuzzes "cold". The tree is untrusted, so the walk is
/// depth-capped ([`DICT_MAX_DEPTH`]) to avoid stack overflow.
pub fn extract_go_dictionary_tokens(source: &str) -> Result<Vec<String>, GoParseError> {
    Ok(extract_go_dictionary_tokens_located(source)?
        .into_iter()
        .map(|(token, _)| token)
        .collect())
}

/// [`extract_go_dictionary_tokens`], with the 1-based lines each token was
/// found on (the first [`MAX_TOKEN_LINES`] distinct ones).
pub fn extract_go_dictionary_tokens_located(
    source: &str,
) -> Result<Vec<(String, Vec<u32>)>, GoParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|_| GoParseError::Grammar)?;
    let tree = parser.parse(source, None).ok_or(GoParseError::Parse)?;
    let mut tokens = Vec::new();
    collect_dictionary_tokens(tree.root_node(), source.as_bytes(), 0, &mut tokens);
    Ok(tokens)
}

/// Most source lines recorded for one dictionary token.
pub const MAX_TOKEN_LINES: usize = 3;

/// Recursion cap for the untrusted-tree dictionary walk.
const DICT_MAX_DEPTH: usize = 256;

fn collect_dictionary_tokens(
    node: tree_sitter::Node<'_>,
    src: &[u8],
    depth: usize,
    out: &mut Vec<(String, Vec<u32>)>,
) {
    if depth >= DICT_MAX_DEPTH {
        return;
    }
    let kind = node.kind();
    // A package the source imports says nothing of its input.
    if kind == "import_declaration" {
        return;
    }
    if dict_kind_is_string_like(kind) {
        if let Ok(text) = node.utf8_text(src) {
            // `Name string `json:"name,omitempty"``: what a document calls it.
            if node.parent().is_some_and(|parent| {
                parent.kind() == "field_declaration"
                    && parent.child_by_field_name("tag") == Some(node)
            }) {
                for tok in struct_tag_names(text) {
                    push_unique_token(out, tok, node_line(node));
                }
            } else if let Some(tok) = clean_dict_string(text) {
                let tok = if text.starts_with('`') {
                    Some(tok)
                } else {
                    unescaped(&tok)
                };
                if let Some(tok) = tok {
                    push_unique_token(out, tok, node_line(node));
                }
            }
        }
        return; // a string is a leaf value — never recurse into its content
    }
    if dict_kind_is_number_like(kind) {
        if let Ok(text) = node.utf8_text(src) {
            if let Some(tok) = clean_dict_number(text) {
                push_unique_token(out, tok, node_line(node));
            }
        }
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_dictionary_tokens(child, src, depth + 1, out);
    }
}

/// The names that a struct field's tag gives it (`json:"name,omitempty"
/// yaml:"name"`), each once, and as a key of a JSON object too.
fn struct_tag_names(tag: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut add = |name: String| {
        if !names.contains(&name) {
            names.push(name);
        }
    };
    let Some(mut rest) = clean_dict_tag(tag) else {
        return names;
    };
    while let Some((key, after)) = rest.split_once(":\"") {
        let Some((value, next)) = after.split_once('"') else {
            break;
        };
        let name = value.split([',', ';']).next().unwrap_or_default().trim();
        // XML has its namespace before it, or the elements around it.
        let name = name.rsplit([' ', '>']).next().unwrap_or(name);
        // `-` leaves the field out, and a rule (`validate:"required,max=3"`), a
        // piece of help or a number is no name.
        let format = key.trim();
        if !name.is_empty()
            && name != "-"
            && name.len() <= 64
            && !matches!(
                format,
                "validate" | "binding" | "help" | "usage" | "gorm" | "description"
            )
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || "_-.:$@/".contains(c))
        {
            add(name.to_owned());
            if format == "json" {
                add(format!("\"{name}\":"));
            }
        }
        rest = next;
    }
    names
}

/// A struct tag without its quotes; one in double quotes has those inside escaped.
fn clean_dict_tag(tag: &str) -> Option<&str> {
    tag.trim().strip_prefix('`')?.strip_suffix('`')
}

/// The text of the inside of an interpreted string or a rune literal: `\r\n` is two
/// bytes. `None` when it is no text (`"\xff"`), which a token here has to be.
fn unescaped(inside: &str) -> Option<String> {
    if !inside.contains('\\') {
        return Some(inside.to_owned());
    }
    let mut out = Vec::with_capacity(inside.len());
    let bytes = inside.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            out.push(bytes[at]);
            at += 1;
            continue;
        }
        let digits = |from: usize, len: usize, radix: u32| {
            let text = inside.get(from..from + len)?;
            u32::from_str_radix(text, radix).ok()
        };
        let (value, len) = match *bytes.get(at + 1)? {
            b'a' => (7, 2),
            b'b' => (8, 2),
            b'f' => (12, 2),
            b'n' => (10, 2),
            b'r' => (13, 2),
            b't' => (9, 2),
            b'v' => (11, 2),
            quoted @ (b'\\' | b'"' | b'\'') => (u32::from(quoted), 2),
            b'x' => (digits(at + 2, 2, 16)?, 4),
            b'0'..=b'7' => (digits(at + 1, 3, 8)?, 4),
            b'u' => {
                let c = char::from_u32(digits(at + 2, 4, 16)?)?;
                out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
                at += 6;
                continue;
            }
            b'U' => {
                let c = char::from_u32(digits(at + 2, 8, 16)?)?;
                out.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
                at += 10;
                continue;
            }
            _ => return None,
        };
        out.push(u8::try_from(value).ok()?);
        at += len;
    }
    String::from_utf8(out).ok()
}

fn dict_kind_is_string_like(kind: &str) -> bool {
    kind.contains("string")
        || matches!(
            kind,
            "char_literal"
                | "character_literal"
                | "rune_literal"
                | "interpolated_string_literal"
                | "heredoc_content"
                | "quoted_content"
        )
}

fn dict_kind_is_number_like(kind: &str) -> bool {
    matches!(
        kind,
        "integer_literal"
            | "int_literal"
            | "integer"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "number"
            | "numeric_literal"
            | "float_literal"
    )
}

/// Strip an optional byte/raw/format prefix (`b`, `r`, `f`, `u`, `L`, ...), one
/// matching layer of surrounding quotes/backticks, and raw-string `#` hashes from
/// a string-like literal, keeping the inner bytes verbatim (no unescaping). Rejects
/// empty/whitespace and results outside 1..=64 bytes.
fn clean_dict_string(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    let lead = s.bytes().take_while(u8::is_ascii_alphabetic).count();
    if lead > 0
        && s.as_bytes()
            .get(lead)
            .is_some_and(|&c| matches!(c, b'"' | b'\'' | b'`' | b'#'))
    {
        s = &s[lead..];
    }
    let hashes = s.bytes().take_while(|b| *b == b'#').count();
    if hashes > 0 && s.len() >= 2 * hashes {
        s = &s[hashes..s.len() - hashes];
    }
    let b = s.as_bytes();
    if b.len() >= 2 {
        let (first, last) = (b[0], b[b.len() - 1]);
        if matches!(first, b'"' | b'\'' | b'`') && first == last {
            s = &s[1..s.len() - 1];
        }
    }
    if s.trim().is_empty() || s.len() > 64 {
        return None;
    }
    Some(s.to_owned())
}

/// Keep a number-like literal verbatim (trimmed); reject empty / over 32 bytes.
fn clean_dict_number(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    Some(s.to_owned())
}

fn push_unique_token(out: &mut Vec<(String, Vec<u32>)>, tok: String, line: u32) {
    match out.iter_mut().find(|(existing, _)| *existing == tok) {
        Some((_, lines)) => {
            if lines.len() < MAX_TOKEN_LINES && !lines.contains(&line) {
                lines.push(line);
            }
        }
        None => out.push((tok, vec![line])),
    }
}

/// The 1-based source line a node starts on.
fn node_line(node: tree_sitter::Node<'_>) -> u32 {
    u32::try_from(node.start_position().row)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dictionary_tokens_record_their_source_lines() {
        let toks = extract_go_dictionary_tokens_located(
            "package p\nfunc F(s string) bool {\n\treturn s == \"WGT1\"\n}\nconst T = \"WGT1\"\n",
        )
        .expect("parses");
        let found = toks
            .iter()
            .find(|(token, _)| token == "WGT1")
            .unwrap_or_else(|| panic!("WGT1 not mined: {toks:?}"));
        assert_eq!(found.1, vec![3, 5], "{toks:?}");
    }

    /// What the target calls the fields of a document is in its struct tags, and what
    /// it imports is no part of one.
    #[test]
    fn dictionary_tokens_are_the_names_in_struct_tags_and_no_imports() {
        let toks = extract_go_dictionary_tokens(concat!(
            "package p\nimport (\n\t\"encoding/json\"\n)\nimport \"errors\"\n",
            "type Rule struct {\n",
            "\tName string `json:\"name,omitempty\" yaml:\"name\" validate:\"required\"`\n",
            "\tKey string `xml:\"urn:x key,attr\" toml:\"rule_key\"`\n",
            "\tHidden string `json:\"-\"`\n",
            "}\n",
            "const Sep = \"\\r\\n\"\nconst Raw = `a\\r`\nconst Mark = \"\\xff\\xfe\"\n",
            "const Pi = \"\\u03c0\\x41\\101\"\nvar q = '\\''\n",
        ))
        .expect("parse");
        assert_eq!(
            toks,
            [
                "name",
                "\"name\":",
                "key",
                "rule_key",
                "\r\n",
                "a\\r",
                "\u{3c0}AA",
                "'"
            ],
        );
    }

    #[test]
    fn extracts_string_and_integer_dictionary_tokens() {
        let toks = extract_go_dictionary_tokens(
            "package p\nfunc f(n int) string {\n\tx := \"MAGIC\"\n\tif n == 4919 {\n\t\treturn x\n\t}\n\treturn x\n}\n",
        )
        .expect("parse");
        assert!(toks.contains(&"MAGIC".to_string()), "tokens: {toks:?}");
        assert!(toks.contains(&"4919".to_string()), "tokens: {toks:?}");
    }

    const SRC: &str = "package parser\nimport \"errors\"\nfunc ParseRecord(data []byte) (int, error) {\n  if len(data) == 0 { return 0, errors.New(\"empty\") }\n  return len(data), nil\n}\nfunc Decode(s string, limit int) string { return s }\nfunc (p *Decoder) Feed(chunk []byte) error { return nil }\nfunc NewDecoder() *Decoder { return nil }\nfunc unexported(s string) {}\n";

    #[test]
    fn extracts_exported_function_with_typed_params() {
        let fns = parse_go_functions(SRC).unwrap();
        let pr = fns.iter().find(|f| f.name == "ParseRecord").unwrap();
        assert_eq!(pr.package, "parser");
        assert!(pr.is_exported && !pr.is_method);
        assert_eq!(pr.params.len(), 1);
        assert_eq!(pr.params[0].name, "data");
        assert_eq!(pr.params[0].ty, "[]byte");
        // A multi-value result comes back as its written parameter_list.
        assert_eq!(pr.returns.as_deref(), Some("(int, error)"));
    }

    #[test]
    fn multi_name_params_and_types() {
        let fns = parse_go_functions(SRC).unwrap();
        let d = fns.iter().find(|f| f.name == "Decode").unwrap();
        assert_eq!(d.params.len(), 2);
        assert_eq!(d.params[0].ty, "string");
        assert_eq!(d.params[1].ty, "int");
    }

    #[test]
    fn detects_method_with_receiver() {
        let fns = parse_go_functions(SRC).unwrap();
        let feed = fns.iter().find(|f| f.name == "Feed").unwrap();
        assert!(feed.is_method);
        assert_eq!(feed.receiver_type.as_deref(), Some("*Decoder"));
        // The result is carried so a constructor can be told from any other
        // no-arg function — see `GoFunc::returns`.
        let ctor = fns
            .iter()
            .find(|f| f.name == "NewDecoder")
            .expect("NewDecoder parsed");
        assert_eq!(ctor.returns.as_deref(), Some("*Decoder"));
        assert!(ctor.params.is_empty());
        assert_eq!(feed.returns.as_deref(), Some("error"));
        assert_eq!(feed.params.len(), 1, "receiver excluded from params");
        assert_eq!(feed.params[0].ty, "[]byte");
    }

    #[test]
    fn exported_flag() {
        let fns = parse_go_functions(SRC).unwrap();
        assert!(
            !fns.iter()
                .find(|f| f.name == "unexported")
                .unwrap()
                .is_exported
        );
    }

    #[test]
    fn extracts_explicit_struct_fields_and_fails_closed_on_embedding() {
        let source = r#"
package parser
type Header struct {
    Magic string `json:"magic"`
    Count int
    hidden bool
}
type Embedded struct { Header }
type Alias Header
"#;
        let types = parse_go_data_types(source).expect("parse types");
        let header = types.iter().find(|ty| ty.name == "Header").unwrap();
        let fields = header.fields.as_ref().expect("named fields parsed");
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "Magic");
        assert_eq!(fields[0].ty, "string");
        assert_eq!(fields[0].json_name, "magic");
        assert!(fields[0].is_exported);
        assert!(!fields[2].is_exported);
        let embedded = types.iter().find(|ty| ty.name == "Embedded").unwrap();
        assert!(embedded.fields.is_none(), "embedding must fail closed");
        let alias = types.iter().find(|ty| ty.name == "Alias").unwrap();
        assert!(
            alias.fields.is_none(),
            "aliases are not flattened by guesswork"
        );
    }

    #[test]
    fn json_field_tags_keep_seed_keys_in_sync_with_go_decoder() {
        let types = parse_go_data_types(
            "package p\ntype Good struct { Code int `json:\"wire_code,omitempty\"` }\n\
             type Hidden struct { Code int `json:\"-\"` }\n\
             type Quoted struct { Code int `json:\"code,string\"` }\n",
        )
        .unwrap();
        assert_eq!(types[0].fields.as_ref().unwrap()[0].json_name, "wire_code");
        assert!(types[1].fields.is_none());
        assert!(types[2].fields.is_none());
    }

    #[test]
    fn counts_parse_errors() {
        assert_eq!(count_parse_errors("package x\nfunc ok() {}\n"), 0);
    }

    const FUZZ_TEST: &str = "package parser\n\
        \n\
        import (\n\
        \t\"bytes\"\n\
        \t\"testing\"\n\
        )\n\
        \n\
        func FuzzParse(f *testing.F) {\n\
        \tf.Add([]byte(\"seed\"))\n\
        \tf.Fuzz(func(t *testing.T, data []byte) { _ = bytes.MinRead })\n\
        }\n\
        \n\
        func Fuzz_copy_at(f *testing.F) {}\n\
        func Fuzzy(f *testing.F) {}\n\
        func FuzzTwo(f *testing.F, n int) {}\n\
        func FuzzT(t *testing.T) {}\n\
        func FuzzResult(f *testing.F) error { return nil }\n\
        func FuzzGeneric[T any](f *testing.F) {}\n\
        func (w Widget) FuzzMethod(f *testing.F) {}\n\
        func TestParse(t *testing.T) {}\n";

    #[test]
    fn finds_the_native_fuzz_tests_of_a_test_file() {
        let tests = parse_go_fuzz_tests(FUZZ_TEST).unwrap();
        let found: Vec<(&str, u32, &str)> = tests
            .iter()
            .map(|t| (t.name.as_str(), t.line, t.package.as_str()))
            .collect();
        assert_eq!(
            found,
            [("FuzzParse", 8, "parser"), ("Fuzz_copy_at", 13, "parser")]
        );
    }

    #[test]
    fn a_fuzz_test_takes_testing_f_under_the_name_the_file_imports_it_as() {
        let aliased = "package parser_test\nimport tst \"testing\"\n\
                       func FuzzParse(f *tst.F) {}\nfunc FuzzOther(f *testing.F) {}\n";
        let tests = parse_go_fuzz_tests(aliased).unwrap();
        assert_eq!(tests.len(), 1, "{tests:?}");
        assert_eq!(tests[0].name, "FuzzParse");
        assert_eq!(tests[0].package, "parser_test");
        // Without the testing import there is no fuzz test.
        let unimported = "package parser\nfunc FuzzParse(f *testing.F) {}\n";
        assert!(parse_go_fuzz_tests(unimported).unwrap().is_empty());
    }

    #[test]
    fn imports_are_listed_in_source_order() {
        let imports = parse_go_imports(
            "package p\nimport \"os\"\nimport (\n\tw \"example.com/widget/codec\"\n\t`strings`\n)\n",
        )
        .unwrap();
        assert_eq!(imports, ["os", "example.com/widget/codec", "strings"]);
    }

    #[test]
    fn the_testing_import_is_rewritten_in_place() {
        let rewritten = rewrite_testing_import(FUZZ_TEST, "example.com/h/bhftesting").unwrap();
        assert!(
            rewritten.contains("\t\"example.com/h/bhftesting\"\n"),
            "{rewritten}"
        );
        assert!(!rewritten.contains("\"testing\""), "{rewritten}");
        assert_eq!(rewritten.lines().count(), FUZZ_TEST.lines().count());
        assert_eq!(
            parse_go_imports(&rewritten).unwrap(),
            ["bytes", "example.com/h/bhftesting"]
        );
        let aliased = rewrite_testing_import(
            "package p\nimport tst \"testing\"\n",
            "example.com/h/bhftesting",
        )
        .unwrap();
        assert_eq!(
            aliased,
            "package p\nimport tst \"example.com/h/bhftesting\"\n"
        );
        assert!(rewrite_testing_import("package p\nimport \"os\"\n", "x").is_none());
    }
}
