// SPDX-License-Identifier: Apache-2.0

//! JavaScript / Node.js fuzzing lane (M3.7).
//!
//! Strategy (like the Python/Perl lanes): reuse bhf's builtin engine over the
//! framed fork-server protocol driving a warm Node process. An **exported** function
//! taking at least one argument is the fuzzable unit. The generated launcher execs
//! `node js_runtime/bhf_driver.js`, which `require`s the target module, calls the
//! function with the fuzz bytes decoded to a `Buffer` (or a UTF-8 `string`), folds the
//! functions and branches each input ran, from counters `js_runtime/bhf_cov.js` puts
//! into the target's source as it loads, into the shared `BHF_COV_SHM` edge bitmap, and
//! reports an uncaught non-rejection exception as a finding (exit 86) — no Jazzer.js,
//! no jsfuzz, no libFuzzer.
//!
//! This module is the discovery/parser half; the build + launch half is
//! [`crate::auto::js_build`].

/// A discovered, exported JavaScript function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsFunction {
    /// Display + candidate name (the export path, e.g. `parse` or `default`).
    pub name: String,
    /// Dotted export path the driver resolves from `module.exports`
    /// (`""` = the module itself is the function, i.e. `module.exports = fn`).
    pub export_path: String,
    pub line: u32,
    /// How the fuzz bytes are handed to the first parameter.
    pub arg_kind: JsArgKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsArgKind {
    /// A `Buffer` over the fuzz bytes (default; preserves arbitrary bytes).
    Buffer,
    /// A UTF-8 `string` (chosen when the first parameter name reads text-like).
    Str,
    /// A temporary file containing the fuzz bytes. Selected for path/file-name
    /// parameters so file parsers receive content, not an arbitrary nonexistent
    /// filename.
    FilePath,
}

impl JsArgKind {
    pub fn as_env(self) -> &'static str {
        match self {
            JsArgKind::Buffer => "buffer",
            JsArgKind::Str => "string",
            JsArgKind::FilePath => "path",
        }
    }
}

/// Infer the argument kind from the first parameter's name: a text-like name
/// (`str`, `text`, `source`, `input`, `code`, `json`, `xml`, `html`, `url`, `s`)
/// gets a `string`; a byte-like name (`buf`, `bytes`, `data`, `chunk`, `payload`,
/// `raw`) or anything else gets a `Buffer` (the safe default — a `Buffer` also
/// round-trips through a `String()`/`.toString()` a text parser may call).
fn infer_arg_kind(first_param: &str) -> JsArgKind {
    let p = first_param.to_ascii_lowercase();
    if ["path", "filepath", "file_path", "filename", "file_name"]
        .iter()
        .any(|name| p == *name || p.ends_with(name))
    {
        return JsArgKind::FilePath;
    }
    let text_like = [
        "str", "string", "text", "source", "src", "input", "code", "json", "xml", "html", "yaml",
        "url", "uri", "line", "content", "s",
    ];
    let byte_like = [
        "buf", "buffer", "bytes", "data", "chunk", "payload", "raw", "blob",
    ];
    if byte_like.iter().any(|b| p == *b || p.starts_with(b)) {
        return JsArgKind::Buffer;
    }
    if text_like.iter().any(|t| p == *t || p.contains(t)) {
        return JsArgKind::Str;
    }
    JsArgKind::Buffer
}

/// Whether the first parameter's name marks the function as NOT a string/bytes
/// input channel — an internal helper taking an array, options object, callback,
/// or regexp. Fuzzing such a function with a `Buffer`/`string` only produces
/// our-fault `TypeError`s (e.g. validator.js's `multilineRegexp(parts)`), so it is
/// not discovered. Names that are plausibly a string/bytes input (or generic) pass.
fn non_input_first_param(name: &str) -> bool {
    let p = name.to_ascii_lowercase();
    const NON_INPUT: &[&str] = &[
        "parts",
        "arr",
        "array",
        "list",
        "items",
        "item",
        "nodes",
        "node",
        "tree",
        "opts",
        "options",
        "option",
        "config",
        "cfg",
        "settings",
        "obj",
        "object",
        "fn",
        "func",
        "cb",
        "callback",
        "re",
        "regex",
        "regexp",
        "pattern",
        "matches",
        "map",
        "set",
        "el",
        "elem",
        "element",
        "ctx",
        "context",
        "props",
        "params",
        "args",
        "collection",
        "coll",
    ];
    NON_INPUT.contains(&p.as_str())
}

/// Strip JS comments (`//`, `/* */`) and collapse string/template/regex literals so
/// braces/keywords inside them don't confuse the scanner. One line out per line in.
fn normalize(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in source.lines() {
        let bytes = raw.as_bytes();
        let mut line = String::with_capacity(raw.len());
        let mut i = 0;
        let mut in_str: Option<u8> = None;
        while i < bytes.len() {
            let c = bytes[i];
            if in_block {
                if c == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(q) = in_str {
                if c == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if c == q {
                    in_str = None;
                }
                i += 1;
                continue;
            }
            if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                in_block = true;
                i += 2;
                continue;
            }
            if c == b'"' || c == b'\'' || c == b'`' {
                in_str = Some(c);
                line.push(c as char);
                i += 1;
                continue;
            }
            line.push(c as char);
            i += 1;
        }
        out.push(line);
    }
    out
}

/// How much of what follows a line is read for the end of its parameter list.
const HEAD_LINES: usize = 40;

/// The lines with a parameter list that goes on below them as one, which is how a
/// formatter writes a long one:
///
/// ```js
/// export function parse(
///   text,
///   options,
/// ) {
/// ```
///
/// Each stays at its place, and so do the lines that it takes in.
fn heads(lines: &[String]) -> Vec<String> {
    let open = |line: &str| line.matches('(').count() as i64 - line.matches(')').count() as i64;
    let joined = |(at, line): (usize, &String)| {
        let mut left = open(line);
        if left <= 0 {
            return line.clone();
        }
        let mut head = line.clone();
        for more in lines[at + 1..].iter().take(HEAD_LINES) {
            head.push(' ');
            head.push_str(more.trim());
            left += open(more);
            if left <= 0 {
                return head;
            }
        }
        line.clone()
    };
    lines.iter().enumerate().map(joined).collect()
}

/// A top-level function/arrow declaration: `name -> (params, line)`.
#[derive(Clone)]
struct Decl {
    params: Vec<String>,
    line: u32,
}

fn is_ident(s: &str) -> bool {
    let mut ch = s.chars();
    match ch.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    ch.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// The parameter names in a `(...)` list starting at `s` (which begins with `(`).
fn parse_param_names(s: &str) -> Vec<String> {
    let inner = match balanced(s) {
        Some(v) => v,
        None => return Vec::new(),
    };
    inner.split(',').filter_map(param_entry).collect()
}

/// One item of a parameter list as `name`, or `name:Type` when it carries a
/// TypeScript annotation (`data?: string = ""` -> `data:string`). Defaults and
/// a rest `...` are dropped; [`param_name`] and [`arg_kind_for`] read it back.
fn param_entry(item: &str) -> Option<String> {
    let item = item.trim().trim_start_matches("...");
    let name: String = item
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    if name.is_empty() {
        return None;
    }
    let rest = item[name.len()..].trim_start().trim_start_matches('?');
    let annotation = rest
        .trim_start()
        .strip_prefix(':')
        .map(|ty| ty.split('=').next().unwrap_or_default().trim())
        .filter(|ty| !ty.is_empty());
    Some(match annotation {
        Some(ty) => format!("{name}:{ty}"),
        None => name,
    })
}

/// The name of a [`param_entry`].
fn param_name(entry: &str) -> &str {
    entry.split(':').next().unwrap_or(entry)
}

/// How the fuzz bytes reach a first parameter: a file path for a path-like
/// name, else what its TypeScript annotation says (`string` -> a string,
/// `Buffer`/`Uint8Array` -> a Buffer), else, for untyped JavaScript or another
/// type, [`infer_arg_kind`] from the name.
fn arg_kind_for(entry: &str) -> JsArgKind {
    let by_name = infer_arg_kind(param_name(entry));
    if by_name == JsArgKind::FilePath {
        return by_name;
    }
    annotated_arg_kind(entry).unwrap_or(by_name)
}

/// The argument kind a TypeScript annotation asks for, if it is one the
/// driver can supply: any byte-array member wins (a `Buffer` also passes as
/// a string to code that calls `toString`), and `string` alone is a string.
fn annotated_arg_kind(entry: &str) -> Option<JsArgKind> {
    let (_, ty) = entry.split_once(':')?;
    let members: Vec<&str> = ty.split('|').map(str::trim).collect();
    const BYTES: &[&str] = &[
        "Buffer",
        "Uint8Array",
        "ArrayBuffer",
        "Uint8ClampedArray",
        "DataView",
        "Readonly<Uint8Array>",
    ];
    if members.iter().any(|member| BYTES.contains(member)) {
        return Some(JsArgKind::Buffer);
    }
    members
        .iter()
        .all(|member| matches!(*member, "string" | "String"))
        .then_some(JsArgKind::Str)
}

/// The content of a balanced `(...)` starting at the first `(` of `s`.
fn balanced(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let start = s.find('(')?;
    let mut depth = 0i32;
    for (i, &c) in b.iter().enumerate().skip(start) {
        match c {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(s[start + 1..i].to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

/// Extract a `function NAME(...)` / `const NAME = (...) =>` / `NAME = function(...)`
/// declaration on this line: `(name, params)`.
fn parse_decl_line(line: &str) -> Option<(String, Vec<String>)> {
    let t = line.trim();
    // `function NAME(...)` (optionally `async`).
    if let Some(rest) = t
        .strip_prefix("function ")
        .or_else(|| t.strip_prefix("async function "))
    {
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .collect();
        if is_ident(&name) {
            if let Some(paren) = rest.find('(') {
                return Some((name, parse_param_names(&rest[paren..])));
            }
        }
    }
    // `const/let/var NAME = (...) =>` or `= function(...)`.
    for kw in ["const ", "let ", "var "] {
        if let Some(rest) = t.strip_prefix(kw) {
            if let Some((name, params)) = parse_assignment(rest) {
                return Some((name, params));
            }
        }
    }
    // Bare `NAME = function(...)` / `NAME = (...) =>` (no declaration keyword).
    parse_assignment(t)
}

/// `NAME = <function-expr>` → `(name, params)` if the RHS is a function/arrow. In
/// TypeScript the name can have a type.
fn parse_assignment(rest: &str) -> Option<(String, Vec<String>)> {
    let eq = rest.find('=')?;
    let name = rest[..eq].split(':').next().unwrap_or_default();
    let name = name.trim().to_owned();
    if !is_ident(&name) {
        return None;
    }
    let rhs = rest[eq + 1..].trim();
    function_params(rhs).map(|p| (name, p))
}

/// Parse an object-property function assignment `OBJ.PROP = <fn-expr>` or
/// `OBJ.PROP = fnRef` (a reference to a top-level function decl). Returns
/// `(obj, prop, decl)`. Skips the module-export sinks (`module.exports.x`,
/// `exports.x`) and `this.x`, which are handled by the export scan directly.
fn parse_obj_property_fn(
    line: &str,
    decls: &std::collections::HashMap<String, Decl>,
    line_no: u32,
) -> Option<(String, String, Decl)> {
    let t = line.trim().trim_end_matches(';').trim();
    let eq = t.find('=')?;
    // Reject `==`/`=>`/`<=`/`>=`/`!=` — only a plain assignment.
    if t.as_bytes().get(eq + 1) == Some(&b'=') || t[..eq].ends_with(['!', '<', '>', '=']) {
        return None;
    }
    let lhs = t[..eq].trim();
    let rhs = t[eq + 1..].trim();
    let dot = lhs.find('.')?;
    let obj = &lhs[..dot];
    let prop = &lhs[dot + 1..];
    if !is_ident(obj) || !is_ident(prop) || matches!(obj, "module" | "exports" | "this") {
        return None;
    }
    if let Some(params) = function_params(rhs) {
        Some((
            obj.to_owned(),
            prop.to_owned(),
            Decl {
                params,
                line: line_no,
            },
        ))
    } else {
        decls
            .get(rhs)
            .map(|decl| (obj.to_owned(), prop.to_owned(), decl.clone()))
    }
}

/// If `t` is an export assignment of a bare identifier — `module.exports = obj` or
/// an aliased UMD `<mod>.exports = obj` (e.g. `freeModule.exports = he`) — return the
/// exported object's identifier. Used to resolve an exports object built by property
/// assignment to its members.
fn exports_assignment_ident(t: &str) -> Option<&str> {
    let t = t.trim().trim_end_matches(';').trim();
    let eq = t.find('=')?;
    if t.as_bytes().get(eq + 1) == Some(&b'=') {
        return None; // `==`
    }
    let lhs = t[..eq].trim_end();
    if !lhs.ends_with(".exports") {
        return None;
    }
    let rhs = t[eq + 1..].trim();
    is_ident(rhs).then_some(rhs)
}

/// What a statement makes the whole of what its module exports: the value of
/// `module.exports = VALUE`, also where that has other names given to it at once
/// (`exports = module.exports = VALUE`, `const api = module.exports = VALUE`), and of
/// TypeScript's `export = VALUE`.
fn whole_export(t: &str) -> Option<&str> {
    let mut value = t;
    let mut found = false;
    while let Some((target, rest)) = value.split_once('=') {
        let target = target.trim();
        let whole = matches!(target, "module.exports" | "export");
        let variable = ["var ", "let ", "const "]
            .iter()
            .find_map(|keyword| target.strip_prefix(keyword))
            .map_or(target, str::trim);
        // Not `==` or `=>`.
        if rest.starts_with(['=', '>']) || !(whole || is_ident(variable)) {
            break;
        }
        found |= whole;
        value = rest;
    }
    found.then(|| value.trim().trim_end_matches(';').trim())
}

/// The lines that the end of an export list, or of an exported object, is looked for in.
const EXPORT_LINES: usize = 5_000;

/// The functions that the object literal opening on line `start` has written out, each
/// on a line of its own (`read: function (text) {`, `read: (text) => ...`,
/// `read(text) {`), by their keys. `heads` are the `lines` as [`heads`] has them.
fn literal_members(
    lines: &[String],
    heads: &[String],
    raw: &[&str],
    start: usize,
) -> Vec<(String, Decl)> {
    let mut members = Vec::new();
    let mut depth = 0i32;
    for (idx, line) in lines.iter().enumerate().skip(start).take(EXPORT_LINES) {
        if depth == 1 {
            let head = &heads[idx];
            let value = head.split_once(':').map(|(_, value)| value);
            let member = match value.and_then(function_params) {
                // Without its quotes only the line itself has the key.
                Some(params) => raw.get(idx).and_then(|line| {
                    let key = line.split_once(':')?.0.trim();
                    let bare = key.trim_matches(['\'', '"']);
                    let whole = [key.len(), key.len().wrapping_sub(2)].contains(&bare.len());
                    (whole && is_ident(bare)).then(|| (bare.to_owned(), params))
                }),
                None => class_member_signature(head.trim()),
            };
            if let Some((key, params)) = member {
                let line = (idx + 1) as u32;
                members.push((key, Decl { params, line }));
            }
        }
        for byte in line.bytes() {
            match byte {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => {
                    depth -= 1;
                    if depth <= 0 {
                        return members;
                    }
                }
                _ => {}
            }
        }
    }
    members
}

/// What the export list that starts on line `start` exports (`export { parse, read as
/// default };`): the name of each in the module, and the one it has outside. None for
/// one that passes on what another module exports (`export { parse } from './parse'`).
fn export_list(lines: &[String], start: usize) -> Vec<(String, String)> {
    let opens = |line: &String| {
        let rest = line.trim().strip_prefix("export")?.trim_start();
        rest.starts_with('{').then_some(())
    };
    if lines.get(start).and_then(opens).is_none() {
        return Vec::new();
    }
    let mut text = String::new();
    for line in lines[start..].iter().take(EXPORT_LINES) {
        text.push_str(line);
        text.push(' ');
        if line.contains('}') {
            break;
        }
    }
    let Some((list, after)) = text
        .split_once('{')
        .and_then(|(_, list)| list.split_once('}'))
    else {
        return Vec::new();
    };
    if after.trim_start().starts_with("from") {
        return Vec::new();
    }
    list.split(',')
        .filter_map(|entry| {
            let words: Vec<&str> = entry.split_whitespace().collect();
            let (inside, outside) = match words[..] {
                [name] => (name, name),
                [inside, "as", outside] => (inside, outside),
                _ => return None,
            };
            (is_ident(inside) && is_ident(outside)).then(|| (inside.to_owned(), outside.to_owned()))
        })
        .collect()
}

/// If `rhs` is a function/arrow expression, return its parameter names.
fn function_params(rhs: &str) -> Option<Vec<String>> {
    let rhs = rhs.trim();
    if let Some(after) = rhs
        .strip_prefix("function")
        .or_else(|| rhs.strip_prefix("async function"))
    {
        // `function [name](...)`
        let after = after.trim_start();
        let paren = after.find('(')?;
        return Some(parse_param_names(&after[paren..]));
    }
    let arrow = rhs.strip_prefix("async ").unwrap_or(rhs).trim_start();
    // Arrow: `(...) =>` or `x =>`.
    if arrow.starts_with('(') {
        // Must actually be an arrow: `=>` after the params, in TypeScript with the
        // type of the result between them.
        let inner = balanced(arrow)?;
        let after = arrow[inner.len() + 2..].trim_start();
        let is_arrow = after.starts_with("=>") || (after.starts_with(':') && after.contains("=>"));
        return is_arrow.then(|| inner.split(',').filter_map(param_entry).collect());
    }
    // `single =>` single-identifier arrow.
    let name: String = arrow
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    if !name.is_empty() {
        let after = &arrow[name.len()..];
        if after.trim_start().starts_with("=>") {
            return Some(vec![name]);
        }
    }
    None
}

/// Scan JS source for exported, fuzzable functions.
pub fn parse_js(source: &str) -> Vec<JsFunction> {
    let lines = normalize(source);
    let heads = heads(&lines);
    // Pass 1: collect top-level declarations (name -> params, line).
    let mut decls: std::collections::HashMap<String, Decl> = std::collections::HashMap::new();
    for (idx, line) in heads.iter().enumerate() {
        if let Some((name, params)) = parse_decl_line(line) {
            decls.entry(name).or_insert(Decl {
                params,
                line: (idx + 1) as u32,
            });
        }
    }
    // Pass 1b: object-property function assignments (`OBJ.PROP = fn` / `= fnRef`), so an
    // exports object built up by assignment — the common CommonJS/UMD idiom
    // `var he = {}; he.decode = ...; module.exports = he;` — can be resolved to its
    // members when that object is exported. Keyed by the object identifier.
    let mut obj_props: std::collections::HashMap<String, Vec<(String, Decl)>> =
        std::collections::HashMap::new();
    // Raw source lines (indices align with `lines`) — needed to recover object-literal
    // KEYS, which `normalize` strips because it discards quoted-string contents (a key
    // like `'encode'` survives normalization only as the bare quote).
    let raw: Vec<&str> = source.lines().collect();
    // The line of the literal that a variable starts as.
    let mut literals: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (idx, line) in heads.iter().enumerate() {
        if let Some((obj, prop, decl)) = parse_obj_property_fn(line, &decls, (idx + 1) as u32) {
            obj_props.entry(obj).or_default().push((prop, decl));
        }
        // `[var|let|const] IDENT = { key: fnRef, ... }` — an exports object built as an
        // object literal (`he`'s `var he = { 'encode': encode, 'decode': decode };`).
        // Map each function-valued property (export name = key) to its decl.
        if let Some(obj) = object_literal_var(line) {
            for (key, val) in brace_kv(&raw, idx) {
                if let Some(decl) = decls.get(&val) {
                    obj_props
                        .entry(obj.clone())
                        .or_default()
                        .push((key, decl.clone()));
                }
            }
            literals.entry(obj).or_insert(idx);
        }
    }
    // The functions of the literal that opens on a line, and those of an object by its
    // name: given to it one by one, or in the literal that it starts as.
    let in_literal = |idx: usize| -> Vec<(String, Decl)> {
        let named = brace_kv(&raw, idx)
            .into_iter()
            .filter_map(|(key, value)| Some((key, decls.get(&value)?.clone())));
        named
            .chain(literal_members(&lines, &heads, &raw, idx))
            .collect()
    };
    let in_object = |name: &str| -> Vec<(String, Decl)> {
        let given = obj_props.get(name).cloned().unwrap_or_default();
        let written = literals
            .get(name)
            .map(|idx| literal_members(&lines, &heads, &raw, *idx))
            .unwrap_or_default();
        given.into_iter().chain(written).collect()
    };

    let mut out: Vec<JsFunction> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut push = |name: String, export_path: String, params: &[String], line: u32| {
        if params.is_empty()
            || non_input_first_param(param_name(&params[0]))
            || !seen.insert(export_path.clone())
        {
            return;
        }
        out.push(JsFunction {
            name,
            export_path,
            line,
            arg_kind: arg_kind_for(&params[0]),
        });
    };

    for (idx, line) in heads.iter().enumerate() {
        let t = line.trim();
        let line_no = (idx + 1) as u32;

        // ESM: `export function NAME(...)` / `export async function NAME(...)`.
        if let Some(rest) = t
            .strip_prefix("export function ")
            .or_else(|| t.strip_prefix("export async function "))
        {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if is_ident(&name) {
                if let Some(paren) = rest.find('(') {
                    let params = parse_param_names(&rest[paren..]);
                    push(name.clone(), name, &params, line_no);
                }
            }
            continue;
        }
        // ESM: `export const NAME = (...) =>` / `= function(...)`.
        if let Some(rest) = t
            .strip_prefix("export const ")
            .or_else(|| t.strip_prefix("export let "))
            .or_else(|| t.strip_prefix("export var "))
        {
            if let Some((name, params)) = parse_assignment(rest) {
                push(name.clone(), name, &params, line_no);
            } else if let Some((name, value)) = rest.split_once('=') {
                // `export const codec = { decode(text) { ... } }`.
                let name = name.split(':').next().unwrap_or_default().trim();
                if is_ident(name) && value.trim_start().starts_with('{') {
                    for (key, decl) in in_literal(idx) {
                        let path = format!("{name}.{key}");
                        push(path.clone(), path, &decl.params, decl.line);
                    }
                }
            }
            continue;
        }
        // ESM default: `export default function [NAME](...)`.
        if let Some(rest) = t.strip_prefix("export default ") {
            if let Some(params) = function_params(rest) {
                push("default".to_owned(), "default".to_owned(), &params, line_no);
            } else if let Some(decl) = decls.get(rest.trim_end_matches(';').trim()) {
                // `export default someTopLevelFn`.
                let (p, l) = (decl.params.clone(), decl.line);
                push("default".to_owned(), "default".to_owned(), &p, l);
            } else {
                // `export default { parse, read(text) { ... } }`, or the name of one.
                let members = match rest.trim_start().starts_with('{') {
                    true => in_literal(idx),
                    false => in_object(rest.trim_end_matches(';').trim()),
                };
                for (key, decl) in members {
                    let path = format!("default.{key}");
                    push(path.clone(), path, &decl.params, decl.line);
                }
            }
            continue;
        }
        // ESM: `export { parse, read as default }`, as bundlers end a module.
        for (inside, outside) in export_list(&lines, idx) {
            if let Some(decl) = decls.get(&inside) {
                let (p, l) = (decl.params.clone(), decl.line);
                push(outside.clone(), outside, &p, l);
            }
        }

        // CommonJS: `exports.NAME = ...` / `module.exports.NAME = ...`.
        for prefix in ["exports.", "module.exports."] {
            if let Some(rest) = t.strip_prefix(prefix) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                    .collect();
                if !is_ident(&name) {
                    continue;
                }
                let after = rest[name.len()..].trim_start();
                if let Some(rhs) = after.strip_prefix('=') {
                    let rhs = rhs.trim();
                    if let Some(params) = function_params(rhs) {
                        // Inline function expression.
                        push(name.clone(), name, &params, line_no);
                    } else if let Some(decl) = decls.get(rhs.trim_end_matches(';').trim()) {
                        // `exports.NAME = someTopLevelFn`.
                        let (p, l) = (decl.params.clone(), decl.line);
                        push(name.clone(), name, &p, l);
                    } else if rhs.starts_with('{') {
                        // `exports.NAME = { decode(text) { ... } }`.
                        for (key, decl) in in_literal(idx) {
                            let path = format!("{name}.{key}");
                            push(path.clone(), path, &decl.params, decl.line);
                        }
                    }
                }
            }
        }

        // CommonJS default: `module.exports = function(...)` / `= (...) =>`.
        let whole = whole_export(t);
        if let Some(rhs) = whole {
            if let Some(params) = function_params(rhs) {
                push("default".to_owned(), String::new(), &params, line_no);
            } else if rhs.starts_with('{') {
                // `module.exports = { key: fn, shorthand }` — the export name is the KEY
                // (`require(mod).key`), resolved to the value's decl. Shorthand keys
                // equal their value. Or the functions are written out in it.
                for (key, decl) in in_literal(idx) {
                    push(key.clone(), key, &decl.params, decl.line);
                }
            } else if let Some(decl) = decls.get(rhs) {
                let (p, l) = (decl.params.clone(), decl.line);
                push("default".to_owned(), String::new(), &p, l);
            }
        }

        // CommonJS / UMD: `module.exports = OBJ` or an aliased `<mod>.exports = OBJ`
        // (e.g. `freeModule.exports = he`) where OBJ is an exports object built by
        // property assignment. Resolve each function member to a dotted export the
        // driver reaches via `require(mod).PROP` at runtime.
        if let Some(ident) = whole.or_else(|| exports_assignment_ident(t)) {
            for (prop, decl) in in_object(ident) {
                push(prop.clone(), prop, &decl.params, decl.line);
            }
        }
    }

    // Pass 2: exported classes → fuzz each public instance method as `Class#method`.
    // The driver `new`s the class (no-arg) and calls the method, so only
    // no-arg-constructible classes qualify (mirrors the C# instance-method guard).
    let classes = collect_classes(&lines, &heads);
    let mut push_method = |export_path: &str, method: &ClassMethod, class_constructible: bool| {
        if method.params.is_empty() || non_input_first_param(param_name(&method.params[0])) {
            return;
        }
        // A static method is `Class.method` (no construction needed — resolved by the
        // driver's dotted path). An instance method is `Class#method` (the driver
        // `new`s the class), so it qualifies only when the class is no-arg-constructible.
        let full = if method.is_static {
            if export_path.is_empty() {
                method.name.clone() // default class export: `mod.method`
            } else {
                format!("{export_path}.{}", method.name)
            }
        } else if class_constructible {
            format!("{export_path}#{}", method.name)
        } else {
            return;
        };
        if !seen.insert(full.clone()) {
            return;
        }
        out.push(JsFunction {
            name: full.clone(),
            export_path: full,
            line: method.line,
            arg_kind: arg_kind_for(&method.params[0]),
        });
    };
    for (idx, line) in heads.iter().enumerate() {
        // TS allows an `abstract` modifier before `class`; normalize it away so the
        // prefix matches (`export abstract class` / `export default abstract class`).
        let normalized = line.trim().replace("abstract class", "class");
        for (class, export_path) in exported_classes(&normalized, idx, &lines, &raw, &classes) {
            if let Some(info) = classes.get(&class) {
                for m in &info.methods {
                    push_method(&export_path, m, info.constructible);
                }
            }
        }
    }
    one_name_each(out)
}

/// The classes that the statement `t`, on line `idx`, exports: the name of each among
/// `classes`, and the export path that the driver resolves it by.
fn exported_classes(
    t: &str,
    idx: usize,
    lines: &[String],
    raw: &[&str],
    classes: &std::collections::HashMap<String, ClassInfo>,
) -> Vec<(String, String)> {
    // What a class is given to: `class [Name] ...` itself, or the name of one.
    let class_of = |value: &str| {
        let value = value.trim().trim_end_matches(';').trim();
        match value.strip_prefix("class") {
            Some(rest) if rest.is_empty() || rest.starts_with([' ', '{']) => {
                class_name(rest).or_else(|| class_at_line(classes, (idx + 1) as u32))
            }
            _ => is_ident(value).then(|| value.to_owned()),
        }
    };
    if let Some(rest) = t.strip_prefix("export class ") {
        return class_name(rest)
            .map(|name| (name.clone(), name))
            .into_iter()
            .collect();
    }
    if let Some(value) = t.strip_prefix("export default ") {
        // ESM default: interop-loaded as `mod.default`.
        if value.trim_start().starts_with('{') {
            let pairs = brace_kv(raw, idx).into_iter();
            return pairs
                .map(|(key, value)| (value, format!("default.{key}")))
                .collect();
        }
        return class_of(value)
            .map(|name| (name, "default".to_owned()))
            .into_iter()
            .collect();
    }
    if let Some(value) = whole_export(t) {
        if value.starts_with('{') {
            // `module.exports = { Foo, Bar: Baz }`.
            let pairs = brace_kv(raw, idx).into_iter();
            return pairs.map(|(key, value)| (value, key)).collect();
        }
        return class_of(value)
            .map(|name| (name, String::new()))
            .into_iter()
            .collect();
    }
    if let Some((name, value)) = named_export(t) {
        return class_of(value)
            .map(|class| (class, name.to_owned()))
            .into_iter()
            .collect();
    }
    export_list(lines, idx)
}

/// A function that is exported by more names than one (`module.exports = parse;
/// module.exports.parse = parse;`) is one target, by the first of them that is a
/// name: it would have the time of a target for each.
fn one_name_each(functions: Vec<JsFunction>) -> Vec<JsFunction> {
    let unnamed = |function: &JsFunction| {
        let first = function.export_path.split(['#', '.']).next();
        matches!(first, None | Some("" | "default"))
    };
    let mut out: Vec<JsFunction> = Vec::with_capacity(functions.len());
    let mut at = std::collections::HashMap::new();
    for function in functions {
        // One line declares one function here.
        match at.entry(function.line) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(out.len());
                out.push(function);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                let kept = &mut out[*entry.get()];
                if unnamed(kept) && !unnamed(&function) {
                    *kept = function;
                }
            }
        }
    }
    out
}

/// A public method of a class (instance or static).
#[derive(Clone)]
struct ClassMethod {
    name: String,
    params: Vec<String>,
    line: u32,
    is_static: bool,
}

/// A discovered class: its methods and whether it is no-arg-constructible.
struct ClassInfo {
    methods: Vec<ClassMethod>,
    constructible: bool,
    open_line: u32,
}

/// The class name after a `class ` keyword (up to `extends`/`{`/whitespace).
fn class_name(rest: &str) -> Option<String> {
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    is_ident(&name).then_some(name)
}

/// `exports.NAME = VALUE` / `module.exports.NAME = VALUE`.
fn named_export(t: &str) -> Option<(&str, &str)> {
    let rest = t
        .strip_prefix("exports.")
        .or_else(|| t.strip_prefix("module.exports."))?;
    let (name, value) = rest.split_once('=')?;
    let name = name.trim();
    (is_ident(name) && !value.starts_with(['=', '>'])).then_some((name, value))
}

fn class_at_line(
    classes: &std::collections::HashMap<String, ClassInfo>,
    line: u32,
) -> Option<String> {
    classes
        .iter()
        .find(|(_, info)| info.open_line == line)
        .map(|(k, _)| k.clone())
}

/// Scan for class declarations and their public instance methods, tracking brace
/// depth so nested braces don't confuse method detection. A class is
/// no-arg-constructible unless it declares a `constructor` with a required argument.
///
/// `heads` are the `lines` as [`heads`] has them: what a method takes is read there.
fn collect_classes(
    lines: &[String],
    heads: &[String],
) -> std::collections::HashMap<String, ClassInfo> {
    let mut classes = std::collections::HashMap::new();
    let mut depth = 0i32;
    // Stack of (class_name, body_depth). A method is directly in the class body when
    // depth == body_depth.
    let mut stack: Vec<(String, i32)> = Vec::new();
    let mut pending_class: Option<String> = None;

    for (idx, line) in lines.iter().enumerate() {
        let t = heads[idx].trim();
        let line_no = (idx + 1) as u32;
        // A class header (any form): `[export] [default] class Name ...` or
        // `... = class Name ...`. Extract the name (may be anonymous).
        if let Some(name) = class_header_name(t) {
            pending_class = Some(name.clone());
            // A TS `abstract class` can never be `new`d, so its instance methods are
            // not fuzzable (static methods still are — gated in push_method).
            let abstract_class = t.split_whitespace().any(|w| w == "abstract");
            classes.entry(name.clone()).or_insert(ClassInfo {
                methods: Vec::new(),
                constructible: !abstract_class,
                open_line: line_no,
            });
        } else if !stack.is_empty() && pending_class.is_none() {
            // Directly inside a class body → method / constructor?
            let (cls, body_depth) = stack.last().unwrap().clone();
            if depth == body_depth {
                if let Some((mname, params)) = class_member_signature(t) {
                    if mname == "constructor" {
                        let required = params
                            .iter()
                            .zip(constructor_has_default(t))
                            .filter(|(_, has_def)| !*has_def)
                            .count();
                        if !params.is_empty() && required > 0 {
                            if let Some(info) = classes.get_mut(&cls) {
                                info.constructible = false;
                            }
                        }
                    } else if let Some(info) = classes.get_mut(&cls) {
                        let is_static = t.split_whitespace().any(|w| w == "static");
                        info.methods.push(ClassMethod {
                            name: mname,
                            params,
                            line: line_no,
                            is_static,
                        });
                    }
                }
            }
        }
        // Brace accounting for this line.
        for ch in line.bytes() {
            match ch {
                b'{' => {
                    depth += 1;
                    if let Some(cls) = pending_class.take() {
                        stack.push((cls, depth));
                    }
                }
                b'}' => {
                    if stack.last().map(|(_, d)| *d == depth).unwrap_or(false) {
                        stack.pop();
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
    }
    classes
}

/// If `t` declares/opens a class, return its name (or a synthetic name for an
/// anonymous class keyed by nothing — callers match anonymous by open line).
fn class_header_name(t: &str) -> Option<String> {
    let idx = t.find("class")?;
    // Require `class` to be a standalone token (preceded by start/space/=, followed
    // by space/{).
    let before_ok = idx == 0 || matches!(t.as_bytes()[idx - 1], b' ' | b'=' | b'(');
    let after = &t[idx + 5..];
    let after_ok = after.starts_with(' ') || after.starts_with('{');
    if !before_ok || !after_ok {
        return None;
    }
    let name = class_name(after).unwrap_or_else(|| format!("__anon_class_{idx}"));
    Some(name)
}

/// A class member signature `name(params) {` (or `=> `-less). Returns None for
/// getters/setters, `private`/`protected` (incl. TS access modifiers and `#`)
/// members, and non-method lines.
fn class_member_signature(t: &str) -> Option<(String, Vec<String>)> {
    let open = t.find('(')?;
    let head = t[..open].trim();
    // Tokens before `(`: modifiers + name. The name is the last token.
    let toks: Vec<&str> = head.split_whitespace().collect();
    let name_tok = *toks.last()?;
    // Exclude getters/setters, generators, non-public (TS `private`/`protected`),
    // and control keywords. `public`/`static`/`async`/`readonly`/`override`/`abstract`
    // modifiers are allowed (TS member methods).
    if toks.iter().any(|m| {
        matches!(
            *m,
            "get"
                | "set"
                | "private"
                | "protected"
                | "abstract"
                | "if"
                | "for"
                | "while"
                | "switch"
                | "catch"
                | "return"
                | "function"
        )
    }) {
        return None;
    }
    let name = name_tok.trim_start_matches('*');
    if name.starts_with('#') || !is_ident(name) {
        return None;
    }
    // The line must open a method body: `) {`, or a TS `): ReturnType {`. A call
    // (`foo()` used as a statement) can't reach here — statements live inside a
    // method body (depth+1), not directly in the class body.
    let after = &t[open..];
    let close = after.find(')')?;
    let post = after[close..].trim_start_matches(')').trim_start();
    // Accept a `{` body directly, or a `:` return-type annotation (TS) that will be
    // followed by the body. Reject a `;` (interface/abstract signature, no body) and
    // a `.`/`(` continuation (a call/chain).
    if !(post.starts_with('{') || post.starts_with(':')) {
        return None;
    }
    let params = parse_param_names(after);
    Some((name.to_owned(), params))
}

/// Per-parameter "can be left out" flags for a `constructor(...)` line: it has a
/// default value, or is optional in TypeScript.
fn constructor_has_default(t: &str) -> Vec<bool> {
    let open = match t.find('(') {
        Some(o) => o,
        None => return Vec::new(),
    };
    let inner = balanced(&t[open..]).unwrap_or_default();
    inner.split(',').map(|p| p.contains(['=', '?'])).collect()
}

/// If `line` is `[var|let|const] IDENT = {` (an object literal assigned to a
/// variable), return `IDENT`. Used to resolve an exports object defined as a literal.
fn object_literal_var(line: &str) -> Option<String> {
    let t = line.trim();
    let rest = t
        .strip_prefix("var ")
        .or_else(|| t.strip_prefix("let "))
        .or_else(|| t.strip_prefix("const "))?;
    let eq = rest.find('=')?;
    let name = rest[..eq].trim();
    if !is_ident(name) {
        return None;
    }
    rest[eq + 1..]
        .trim_start()
        .starts_with('{')
        .then(|| name.to_owned())
}

/// Collect an object literal's `key: value` pairs from RAW source lines starting at
/// `start` (the line with the opening `{`), scanning until the matching close brace.
/// Operates on raw text (not normalized) so quoted keys survive; tracks strings and
/// line comments so braces/`}` inside them don't mis-terminate. The key is the property
/// name (quotes stripped); the value is the leading identifier of the RHS (a function
/// reference). Shorthand `name` yields `(name, name)`.
fn brace_kv(raw: &[&str], start: usize) -> Vec<(String, String)> {
    let mut collected = String::new();
    let mut depth = 0i32;
    let mut started = false;
    let mut in_str: Option<char> = None;
    for line in raw.iter().skip(start) {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i] as char;
            if let Some(q) = in_str {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == q {
                    in_str = None;
                }
                if started && depth == 1 {
                    collected.push(c);
                }
                i += 1;
                continue;
            }
            if c == '/' && bytes.get(i + 1) == Some(&b'/') {
                break; // line comment
            }
            match c {
                '\'' | '"' | '`' => {
                    in_str = Some(c);
                    if started && depth == 1 {
                        collected.push(c);
                    }
                }
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => {
                    depth -= 1;
                    if started && depth == 0 {
                        return parse_object_kv(&collected);
                    }
                }
                // Only collect the OUTER object's entries (depth 1); a nested object
                // value belongs to a property we don't resolve.
                _ if started && depth == 1 => collected.push(c),
                _ => {}
            }
            i += 1;
        }
        collected.push(' ');
    }
    Vec::new()
}

/// Parse `key: value` / shorthand pairs from an object-literal body. Key quotes are
/// stripped; value is the leading identifier of the RHS.
fn parse_object_kv(inner: &str) -> Vec<(String, String)> {
    inner
        .split(',')
        .filter_map(|entry| {
            let (key, val) = match entry.split_once(':') {
                Some((k, v)) => {
                    let key = k.trim().trim_matches(['\'', '"']).to_owned();
                    let val: String = v
                        .trim()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                        .collect();
                    (key, val)
                }
                None => {
                    let id: String = entry
                        .trim()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                        .collect();
                    (id.clone(), id)
                }
            };
            (is_ident(&key) && is_ident(&val)).then_some((key, val))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commonjs_object_export() {
        let src = "\
function parse(input) { return input.length; }
function helper(x) { return x; }
module.exports = { parse, helper };
";
        let fns = parse_js(src);
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"parse"));
        assert!(names.contains(&"helper"));
        let parse = fns.iter().find(|f| f.name == "parse").unwrap();
        assert_eq!(parse.export_path, "parse");
        assert_eq!(parse.arg_kind, JsArgKind::Str); // "input" is text-like
    }

    #[test]
    fn typescript_annotations_choose_the_argument_kind_over_the_name() {
        let src = "\
export function decode(data: string): number { return data.length; }
export function parseText(text: Buffer): number { return text.length; }
export function readRecord(input: Uint8Array): number { return input.length; }
export function either(raw: string | Buffer): number { return raw.length; }
export function optional(data?: string = \"\"): number { return data.length; }
export function load(filePath: string): string { return filePath; }
export const arrow = (payload: String) => payload.length;
export function untyped(data) { return data.length; }
export function counted(data: number): number { return data; }
export class Reader {
  static parse(chunk: string): number { return chunk.length; }
}
";
        let kinds: std::collections::HashMap<String, JsArgKind> = parse_js(src)
            .into_iter()
            .map(|f| (f.export_path, f.arg_kind))
            .collect();
        let kind = |path: &str| {
            *kinds
                .get(path)
                .unwrap_or_else(|| panic!("{path} not discovered: {kinds:?}"))
        };
        assert_eq!(kind("decode"), JsArgKind::Str);
        assert_eq!(kind("parseText"), JsArgKind::Buffer);
        assert_eq!(kind("readRecord"), JsArgKind::Buffer);
        assert_eq!(kind("either"), JsArgKind::Buffer);
        assert_eq!(kind("optional"), JsArgKind::Str);
        assert_eq!(kind("load"), JsArgKind::FilePath);
        assert_eq!(kind("arrow"), JsArgKind::Str);
        assert_eq!(kind("untyped"), JsArgKind::Buffer);
        assert_eq!(kind("counted"), JsArgKind::Buffer);
        assert_eq!(kind("Reader.parse"), JsArgKind::Str);
    }

    #[test]
    fn param_entries_keep_the_annotation_and_drop_defaults_and_rest() {
        assert_eq!(
            param_entry(" data?: string = \"x\" ").as_deref(),
            Some("data:string")
        );
        assert_eq!(
            param_entry("...rest: Buffer[]").as_deref(),
            Some("rest:Buffer[]")
        );
        assert_eq!(param_entry("plain = 3").as_deref(), Some("plain"));
        assert_eq!(param_entry("{ a, b }"), None);
        assert_eq!(param_name("data:string"), "data");
        assert_eq!(
            annotated_arg_kind("data:Readonly<Uint8Array>"),
            Some(JsArgKind::Buffer)
        );
        assert_eq!(annotated_arg_kind("data:string | number"), None);
        assert_eq!(annotated_arg_kind("data"), None);
    }

    #[test]
    fn commonjs_exports_dot_inline() {
        let src = "exports.decode = function(buf) { return buf.length; };\n";
        let fns = parse_js(src);
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].name, "decode");
        assert_eq!(fns[0].arg_kind, JsArgKind::Buffer); // "buf" is byte-like
    }

    #[test]
    fn commonjs_exports_object_built_by_property_assignment() {
        // `var he = {}; he.decode = decode; module.exports = he;` — an exports object
        // built by property assignment (bhf discovered 0 of these before).
        let src = "\
var decode = function(html) { return html.toLowerCase(); };
var encode = function(string) { return string.toUpperCase(); };
var he = {};
he.decode = decode;
he.encode = encode;
module.exports = he;
";
        let fns = parse_js(src);
        let paths: Vec<&str> = fns.iter().map(|f| f.export_path.as_str()).collect();
        assert!(paths.contains(&"decode"), "decode missing: {paths:?}");
        assert!(paths.contains(&"encode"), "encode missing: {paths:?}");
    }

    #[test]
    fn commonjs_exports_object_literal_with_quoted_keys_and_alias() {
        // The `he` shape: functions defined as var-fn-expressions, collected into an
        // object literal with QUOTED keys (whose contents `normalize` strips, so the
        // key must be recovered from the raw source), exported via a UMD alias. The
        // `'unescape': decode` alias is the `decode` function, which is one target.
        let src = "\
;(function(root) {
\tvar encode = function(string, options) { return string; };
\tvar decode = function(html, options) { return html; };
\tvar clean = function(html) { return html; };
\tvar he = {
\t\t'version': '1.2.0',
\t\t'encode': encode,
\t\t'decode': decode,
\t\t'unescape': decode,
\t\t'strip': clean
\t};
\tvar freeModule = module;
\tfreeModule.exports = he;
}(this));
";
        // `version` is a string, not a function: it must not be a target.
        assert_eq!(paths(src), ["encode", "decode", "strip"]);
    }

    #[test]
    fn non_exported_object_members_are_not_discovered() {
        // An internal object that is NOT exported must not have its members discovered
        // (no false attacker-reachable targets).
        let src = "\
var helper = function(x) { return x; };
var internal = {};
internal.helper = helper;
module.exports = { real: helper };
";
        let fns = parse_js(src);
        let paths: Vec<&str> = fns.iter().map(|f| f.export_path.as_str()).collect();
        assert!(paths.contains(&"real"), "explicit export missing");
        // `helper` reached only via the non-exported `internal` object → not a target.
        assert!(
            !paths.contains(&"helper"),
            "internal (non-exported) object member leaked: {paths:?}"
        );
    }

    #[test]
    fn commonjs_default_function() {
        let src = "module.exports = function(data) { return data; };\n";
        let fns = parse_js(src);
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].export_path, ""); // module itself is the function
        assert_eq!(fns[0].arg_kind, JsArgKind::Buffer);
    }

    #[test]
    fn esm_named_and_arrow() {
        let src = "\
export function parseXml(source) { return source; }
export const toJson = (text) => text;
";
        let fns = parse_js(src);
        assert_eq!(fns.len(), 2);
        assert_eq!(fns[0].name, "parseXml");
        assert_eq!(fns[0].arg_kind, JsArgKind::Str);
        assert_eq!(fns[1].name, "toJson");
    }

    /// The export paths of what `source` exports, in the order of its lines.
    fn paths(source: &str) -> Vec<String> {
        let mut functions = parse_js(source);
        functions.sort_by_key(|function| function.line);
        functions
            .into_iter()
            .map(|function| function.export_path)
            .collect()
    }

    /// An ES module can name what it exports at its end, as every bundler writes it.
    #[test]
    fn an_export_list_names_functions_and_classes() {
        let source = "\
function parse(text) { return text.length; }
const read = (bytes) => bytes.length;
function hidden(text) { return text; }
class Lexer {
  next(source) { return source; }
}
export { parse, read as decode, Lexer as Scanner, missing, type Options };
";
        assert_eq!(paths(source), ["parse", "decode", "Scanner#next"]);

        let lines = "\
function parse(text) { return text.length; }
class Lexer {
  next(source) { return source; }
}
export {
  Lexer,
  parse as default,
};
";
        assert_eq!(paths(lines), ["default", "Lexer#next"]);
        let minified = "function a(text) { return 1; }\nexport{a as parse};\n";
        assert_eq!(paths(minified), ["parse"]);

        // What another module exports is a target there.
        let passed_on = "function parse(text) {}\nexport { parse } from './other';\n";
        assert_eq!(paths(passed_on), [""; 0]);
        let open = "function parse(text) {}\nexport { parse\n";
        assert_eq!(paths(open), [""; 0]);
    }

    #[test]
    fn a_default_export_can_name_what_it_exports() {
        let function = "function parse(text) { return 1; }\nexport default parse;\n";
        let functions = parse_js(function);
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].export_path, "default");
        assert_eq!(
            (functions[0].line, functions[0].arg_kind),
            (1, JsArgKind::Str)
        );

        let class = "class Lexer {\n  next(source) { return 1; }\n}\nexport default Lexer\n";
        assert_eq!(paths(class), ["default#next"]);
        assert_eq!(paths("export default config;\n"), [""; 0]);
    }

    #[test]
    fn all_that_a_module_exports_can_have_other_names_too() {
        let function = "function parse(text) { return 1; }\n";
        for export in [
            "module.exports = parse;",
            "module.exports=parse",
            "exports = module.exports = parse;",
            "module.exports = exports = parse;",
            "const api = module.exports = parse;",
            "export = parse;",
        ] {
            assert_eq!(paths(&format!("{function}{export}\n")), [""], "{export}");
        }
        // The variable `exports` alone exports nothing, and neither does a comparison.
        for none in [
            "exports = parse;",
            "api = parse;",
            "module.exports == parse;",
        ] {
            assert_eq!(paths(&format!("{function}{none}\n")), [""; 0], "{none}");
        }
        let expression = "var api = module.exports = function (text) { return 1; };\n";
        assert_eq!(paths(expression), [""]);
        let arrow = "exports = module.exports = text => text.length;\n";
        assert_eq!(paths(arrow), [""]);
        let object = "exports = module.exports = {\n  read: parse,\n};\n";
        assert_eq!(paths(&format!("{function}{object}")), ["read"]);
        let members = "var api = {};\napi.read = parse;\nexports = module.exports = api;\n";
        assert_eq!(paths(&format!("{function}{members}")), ["read"]);
    }

    #[test]
    fn a_class_is_exported_by_its_name() {
        let class = "class Lexer {\n  next(source) { return 1; }\n}\n";
        for (export, path) in [
            ("module.exports = Lexer;", "#next"),
            ("exports.Scanner = Lexer;", "Scanner#next"),
            ("module.exports.default = Lexer;", "default#next"),
            ("module.exports = { Scanner: Lexer };", "Scanner#next"),
            ("module.exports = { Lexer };", "Lexer#next"),
        ] {
            assert_eq!(paths(&format!("{class}{export}\n")), [path], "{export}");
        }
        let named = "exports.Scanner = class Lexer {\n  next(source) { return 1; }\n};\n";
        assert_eq!(paths(named), ["Scanner#next"]);
        let without = "exports.Scanner = class {\n  next(source) { return 1; }\n};\n";
        assert_eq!(paths(without), ["Scanner#next"]);
        let other = "module.exports = classify;\nfunction classify(text) { return 1; }\n";
        assert_eq!(paths(other), [""]);
    }

    /// How a formatter writes a head that is too long for a line.
    #[test]
    fn a_parameter_list_can_go_on_below() {
        let source = "\
export function parse(
  text,
  options = defaults(),
) {
  return text;
}
export const read = async (
  bytes,
  offset,
) => {
  return bytes;
};
export class Lexer {
  next(
    source,
    at,
  ) {
    return source;
  }
  other(text) { return text; }
}
export class Closed {
  constructor(
    port,
  ) {
    this.port = port;
  }
  next(source) { return source; }
}
export default function (
  text
) {}
";
        let functions = parse_js(source);
        let found: Vec<(&str, u32)> = functions
            .iter()
            .map(|function| (function.export_path.as_str(), function.line))
            .collect();
        assert_eq!(
            found,
            [
                ("parse", 1),
                ("read", 7),
                ("default", 30),
                ("Lexer#next", 14),
                ("Lexer#other", 20),
            ]
        );
        // One without an end takes no part of what comes below it.
        let open = "export function parse(\n".to_owned() + &"  text,\n".repeat(100);
        assert_eq!(paths(&(open + ") {}\n")), [""; 0]);
    }

    #[test]
    fn the_functions_of_an_exported_object_are_targets() {
        let members = "\
  parse: function (text) {
    const inner = { deep(text) { return text; } };
    return text;
  },
  'read': async (bytes) => bytes,
  decode(
    source,
  ) {
    return source;
  },
  get size() { return 1; },
  limit: 4,
};
";
        for (opens, before) in [
            ("module.exports = {\n", ""),
            ("exports = module.exports = {\n", ""),
            ("export default {\n", "default."),
            ("exports.codec = {\n", "codec."),
            ("export const codec = {\n", "codec."),
            ("export const codec: Codec = {\n", "codec."),
        ] {
            let expected = ["parse", "read", "decode"].map(|name| format!("{before}{name}"));
            assert_eq!(paths(&format!("{opens}{members}")), expected, "{opens}");
        }
        for (export, before) in [
            ("module.exports = api;", ""),
            ("export default api;", "default."),
        ] {
            let expected = ["parse", "read", "decode"].map(|name| format!("{before}{name}"));
            let source = format!("const api = {{\n{members}{export}\n");
            assert_eq!(paths(&source), expected, "{export}");
        }
        // One that stays in the module is none.
        assert_eq!(paths(&format!("const api = {{\n{members}")), [""; 0]);
        let named = "function parse(text) {}\nexport default { read: parse };\n";
        assert_eq!(paths(named), ["default.read"]);
        let class = "class Lexer {\n  next(source) {}\n}\nexport default {\n  Lexer,\n};\n";
        assert_eq!(paths(class), ["default.Lexer#next"]);
    }

    #[test]
    fn typescript_arrows_have_types() {
        let source = "\
export const parse = (text: string): Ast => build(text);
export const read: Reader = (bytes) => bytes.length;
export const nested = (text: string, map: (x: string) => string = same()): Ast => build(text);
export const ratio = (width) * 2;
export class Lexer {
  constructor(private readonly name?: string) {}
  next(source: string): Token { return source; }
}
";
        assert_eq!(paths(source), ["parse", "read", "nested", "Lexer#next"]);
        assert_eq!(parse_js(source)[0].arg_kind, JsArgKind::Str);
    }

    /// It had the time of a target for each of its names.
    #[test]
    fn a_function_of_several_names_is_one_target() {
        let source = "\
function parse(text) { return text.length; }
function read(bytes) { return bytes.length; }
module.exports = parse;
module.exports.default = parse;
module.exports.parse = parse;
module.exports.again = parse;
module.exports.read = read;
";
        assert_eq!(paths(source), ["parse", "read"]);
        let class = "\
class Lexer {
  next(source) { return 1; }
}
module.exports = Lexer;
module.exports.Lexer = Lexer;
";
        assert_eq!(paths(class), ["Lexer#next"]);
    }

    #[test]
    fn no_arg_function_not_fuzzable() {
        let src = "module.exports = { version };\nfunction version() { return '1.0'; }\n";
        let fns = parse_js(src);
        assert!(fns.is_empty()); // zero params -> no input channel
    }

    #[test]
    fn exports_dot_reference_to_decl() {
        let src = "\
function tokenize(str) { return str.split(' '); }
exports.tokenize = tokenize;
";
        let fns = parse_js(src);
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].name, "tokenize");
        assert_eq!(fns[0].line, 1); // resolves to the declaration line
    }

    #[test]
    fn arg_kind_inference() {
        assert_eq!(infer_arg_kind("buf"), JsArgKind::Buffer);
        assert_eq!(infer_arg_kind("bytes"), JsArgKind::Buffer);
        assert_eq!(infer_arg_kind("source"), JsArgKind::Str);
        assert_eq!(infer_arg_kind("html"), JsArgKind::Str);
        assert_eq!(infer_arg_kind("filePath"), JsArgKind::FilePath);
        assert_eq!(infer_arg_kind("config_filename"), JsArgKind::FilePath);
        assert_eq!(infer_arg_kind("x"), JsArgKind::Buffer); // unknown -> Buffer default
    }

    #[test]
    fn discovers_exported_class_methods() {
        let src = "\
class Parser {
  parse(input) { return input.length; }
  reset() { }
  #secret(x) { }
  static make() { return new Parser(); }
}
module.exports = { Parser };
";
        let fns = parse_js(src);
        // `Parser#parse` is discovered; `reset` (0 args), `#secret` (private), and
        // `make` (static, 0 args) are not.
        let paths: Vec<&str> = fns.iter().map(|f| f.export_path.as_str()).collect();
        assert!(paths.contains(&"Parser#parse"), "got {paths:?}");
        assert!(!paths.iter().any(|p| p.contains("reset")));
        assert!(!paths.iter().any(|p| p.contains("secret")));
    }

    #[test]
    fn skips_class_needing_ctor_args() {
        let src = "\
class Validator {
  constructor(schema) { this.schema = schema; }
  validate(input) { return this.schema.test(input); }
}
module.exports = { Validator };
";
        // Not no-arg-constructible -> no methods discovered.
        assert!(parse_js(src).is_empty());
    }

    #[test]
    fn typescript_signatures_discovered_types_stripped() {
        let src = "\
export interface Options { strict: boolean; }
export type Result = number | null;
export function parseValue(input: string, opts?: Options): Result {
  return input.length;
}
export class Lexer {
  private state = 0;
  public tokenize(source: string): string[] { return source.split(''); }
  private helper(x: string): void { }
}
";
        let fns = parse_js(src);
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        // Exported function discovered (param name `input` extracted past `: string`).
        assert!(fns.iter().any(|f| f.name == "parseValue"));
        let pv = fns.iter().find(|f| f.name == "parseValue").unwrap();
        assert_eq!(pv.arg_kind, JsArgKind::Str);
        // Public class method discovered; interface/type/private-method excluded.
        assert!(names.contains(&"Lexer#tokenize"));
        assert!(!names.iter().any(|n| n.contains("helper"))); // private
        assert!(!names.iter().any(|n| n.contains("Options"))); // interface
    }

    #[test]
    fn ts_abstract_class_instance_method_skipped() {
        let src = "\
export abstract class Base {
  parse(input: string): void { }
  static create(spec: string): Base { return null; }
}
";
        let fns = parse_js(src);
        // Instance method skipped (abstract can't be `new`d); static method kept.
        assert!(!fns.iter().any(|f| f.export_path.contains('#')));
        assert!(fns.iter().any(|f| f.export_path == "Base.create"));
    }

    #[test]
    fn static_class_method_needs_no_constructor() {
        // A class with a required-arg constructor is not instance-fuzzable, but its
        // STATIC method needs no instance and is still discovered (dotted path).
        let src = "\
class Url {
  constructor(href) { this.href = href; }
  static parse(input) { return new Url(input); }
}
module.exports = { Url };
";
        let fns = parse_js(src);
        let paths: Vec<&str> = fns.iter().map(|f| f.export_path.as_str()).collect();
        assert!(paths.contains(&"Url.parse"), "got {paths:?}"); // static -> dotted
        assert!(!paths.iter().any(|p| p.contains('#'))); // no instance method
    }

    #[test]
    fn exported_class_default_ctor_ok() {
        let src = "\
export class Lexer {
  constructor() { this.pos = 0; }
  tokenize(source) { return source.split(''); }
}
";
        let fns = parse_js(src);
        assert!(fns.iter().any(|f| f.export_path == "Lexer#tokenize"));
    }

    #[test]
    fn skips_non_input_first_param() {
        // An internal helper taking an array/options is not a string/bytes channel.
        let src = "\
export function multilineRegexp(parts, flags) { return parts.join(''); }
export function isEmail(str) { return str.includes('@'); }
";
        let fns = parse_js(src);
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"isEmail"));
        assert!(!names.contains(&"multilineRegexp")); // first param `parts` -> skipped
    }
}
