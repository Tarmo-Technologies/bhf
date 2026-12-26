// SPDX-License-Identifier: Apache-2.0

//! Ranking for the native Go fuzzing lane (M3.3).
//!
//! Go is statically typed, so (like C/Rust) ranking leans on the parameter TYPE:
//! a `[]byte`/`string` byte channel is the attack surface. Unexported functions
//! (lowercase) are dropped (not callable from a separate harness package);
//! exported free functions outrank methods (which need a receiver value).

use crate::InputReachability;
use go_parser::GoFunc;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GoTarget {
    /// The function name (the package is recovered by the build module from go.mod).
    pub name: String,
    pub line: u32,
    pub score: i32,
    pub breakdown: GoScoreBreakdown,
    pub input_reachability: InputReachability,
    /// Free function (not a method) — callable without a receiver value.
    pub is_static: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct GoScoreBreakdown {
    /// A `[]byte`/`string` parameter — the byte channel.
    pub byte_channel_param: i32,
    /// Name marks a parse/decode/read/unmarshal entry point.
    pub parser_name: i32,
    /// 1..=3 params is the harnessable sweet spot.
    pub arity_in_sweet_spot: i32,
    /// Free function — no receiver to construct.
    pub free_function: i32,
    /// Penalty: a method needing a receiver value.
    pub needs_receiver: i32,
    /// Penalty for a getter / writer / String() name.
    pub getter_or_writer_name: i32,
    /// Penalty for registry mutators and callback/opaque inputs. These are easy to
    /// call but rarely exercise the parser/state machine an expert would target.
    pub registry_or_opaque_surface: i32,
    /// Penalty when there is no byte channel at all.
    pub no_byte_channel: i32,
    /// Bonus for a zero-argument state-machine terminal with a sibling public
    /// feeder (`SetArgs([]string)`, `SetInput([]byte)`, `Feed(string)`) on the
    /// same receiver. An expert drives the feeder from fuzz bytes and then calls
    /// the terminal; scoring the terminal in isolation otherwise hides it.
    pub stateful_byte_feeder: i32,
    /// Bonus for a method that reads on in what its receiver was made of
    /// ([`find_data_constructor`]): `NewDecoder(r).Decode(&v)`.
    pub data_constructor: i32,
    /// Penalty for a `MustX` wrapper whose `X` is beside it (#399). `MustX`
    /// panics on any input `X` rejects, by contract, so fuzzing `X` reaches
    /// the same code without that panic; the wrapper ranks below it.
    pub must_wrapper: i32,
    pub total: i32,
}

/// How far at least a `MustX` wrapper ranks below its own score when its `X`
/// is beside it; it always ends below `X`.
const MUST_WRAPPER_PENALTY: i32 = 30;

/// Whether a Go function name follows the `MustX` convention: `Must` and then
/// nothing or an upper-case letter (`MustParse`, `Must`; not `Mustang`).
pub fn is_must_function_name(name: &str) -> bool {
    name.strip_prefix("Must")
        .is_some_and(|rest| rest.chars().next().is_none_or(|c| c.is_ascii_uppercase()))
}

pub fn rank_go_targets(functions: &[GoFunc]) -> Vec<GoTarget> {
    rank_go_targets_beside(functions, &[])
}

/// [`rank_go_targets`] of a file's `functions`, whose types may have their
/// constructors among `others`, those of the package's other files.
pub fn rank_go_targets_beside(functions: &[GoFunc], others: &[GoFunc]) -> Vec<GoTarget> {
    let package = [functions, others].concat();
    let exported: Vec<&GoFunc> = functions.iter().filter(|f| f.is_exported).collect();
    let mut targets: Vec<GoTarget> = exported
        .iter()
        .map(|f| {
            let stateful = find_stateful_byte_feeder(f, functions).is_some();
            let reads_on =
                is_read_through_its_receiver(f) && data_constructors(f, &package).next().is_some();
            let (breakdown, reach) = score(f, stateful, reads_on);
            GoTarget {
                name: f.name.clone(),
                line: f.line,
                score: breakdown.total,
                breakdown,
                input_reachability: reach,
                is_static: !f.is_method,
            }
        })
        .collect();
    rank_must_wrappers_below_their_counterparts(&exported, &mut targets);
    targets.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.line.cmp(&b.line))
    });
    targets
}

/// #399: a `MustX` that sits beside its non-panicking `X` (the same file, a
/// free function beside a free function, a method beside a method of the
/// same receiver) ranks below `X`, by at least [`MUST_WRAPPER_PENALTY`].
/// `exported[i]` is the function `targets[i]` was scored from.
fn rank_must_wrappers_below_their_counterparts(exported: &[&GoFunc], targets: &mut [GoTarget]) {
    let scores: Vec<i32> = targets.iter().map(|target| target.score).collect();
    for (i, must) in exported.iter().enumerate() {
        let Some(plain) = must
            .name
            .strip_prefix("Must")
            .filter(|_| is_must_function_name(&must.name))
        else {
            continue;
        };
        let Some(j) = exported.iter().position(|f| {
            f.name == plain
                && f.is_method == must.is_method
                && receiver_base(f) == receiver_base(must)
        }) else {
            continue;
        };
        let penalty = -MUST_WRAPPER_PENALTY.max(scores[i] - scores[j] + 1);
        let target = &mut targets[i];
        target.breakdown.must_wrapper = penalty;
        target.breakdown.total += penalty;
        target.score = target.breakdown.total;
    }
}

fn is_byte_channel(ty: &str) -> bool {
    let t = ty.trim();
    matches!(t, "[]byte" | "[]string" | "string" | "[]rune") || is_byte_stream(t)
}

/// The types that a target reads its input from: those that a reader over bytes is,
/// and the buffers around one.
pub fn is_byte_stream(ty: &str) -> bool {
    matches!(
        ty.trim(),
        "io.Reader"
            | "io.ReadCloser"
            | "io.ReadSeeker"
            | "io.ReaderAt"
            | "io.ByteReader"
            | "io.ByteScanner"
            | "io.RuneReader"
            | "io.RuneScanner"
            | "*bytes.Reader"
            | "*bytes.Buffer"
            | "*strings.Reader"
            | "*bufio.Reader"
            | "*bufio.Scanner"
    )
}

/// The result types of `func`: none, one, or those of a list, without their names.
pub fn result_types(func: &GoFunc) -> Vec<&str> {
    let returns = func.returns.as_deref().unwrap_or_default().trim();
    let list = returns.strip_prefix('(').and_then(|r| r.strip_suffix(')'));
    let mut depth = 0;
    // `Pair[string, int]` and `func(a, b int) int` have commas of their own.
    let between = |c: char| {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        c == ',' && depth == 0
    };
    let results = list.unwrap_or(returns).split(between).map(str::trim);
    let mut results: Vec<&str> = results.filter(|result| !result.is_empty()).collect();
    // All of a list have a name or none has. `a, b int` are two of one type.
    let mut ty = results.last().and_then(|last| type_of_named(last));
    if ty.is_some() {
        for result in results.iter_mut().rev() {
            ty = type_of_named(result).or(ty);
            *result = ty.unwrap_or(result);
        }
    }
    results
}

/// The type in `name type`; `None` for a type alone.
fn type_of_named(result: &str) -> Option<&str> {
    let (name, ty) = result.split_once(char::is_whitespace)?;
    let is_name = name.chars().all(|c| c.is_alphanumeric() || c == '_')
        && !matches!(name, "chan" | "func" | "interface" | "map" | "struct");
    is_name.then(|| ty.trim_start())
}

/// Whether `func` is an exported `New…` function that gives a `bare` or a `*bare`,
/// alone or with an error.
///
/// Restricted to the naming convention on purpose. Any exported function that gives
/// the type would compile, but only the convention says it is meant to CONSTRUCT one;
/// `Open…`/`Connect…` shapes touch the world, and calling those for every input is not
/// something to do on a guess.
pub fn is_constructor_of(func: &GoFunc, bare: &str) -> bool {
    !func.is_method
        && func.is_exported
        && func.name.starts_with("New")
        && match result_types(func)[..] {
            [made] | [made, "error"] => made.trim_start_matches('*') == bare,
            _ => false,
        }
}

/// Whether the first parameter of the method `target`, its bytes, is where the data
/// goes: `Read` and `ReadAt` with the signatures of `io`, and `ReadInto`.
pub fn is_read(target: &GoFunc) -> bool {
    let into = target.params.first().map(|into| into.ty.trim());
    let as_in_io = |params| target.params.len() == params && result_types(target) == IO_RESULTS;
    target.is_method
        && into == Some("[]byte")
        && match target.name.as_str() {
            "Read" => as_in_io(1),
            "ReadAt" => as_in_io(2),
            name => name == "ReadInto",
        }
}

const IO_RESULTS: [&str; 2] = ["int", "error"];

/// The constructors that give the receiver of the method `target` its data, where the
/// method itself has no parameter for any: `NewDecoder(r io.Reader)` for
/// `Decode(v any)`, `NewTokenizer(src string)` for `Next()`.
pub fn data_constructors<'a>(
    target: &'a GoFunc,
    functions: &'a [GoFunc],
) -> impl Iterator<Item = &'a GoFunc> {
    let own = target.params.iter().any(|p| is_byte_channel(&p.ty)) && !is_read(target);
    let receiver = receiver_base(target).filter(|_| target.is_method && !own);
    functions.iter().filter(move |f| {
        receiver.is_some_and(|receiver| is_constructor_of(f, receiver))
            && f.params.iter().any(|p| is_byte_channel(&p.ty))
    })
}

/// Whether the name of the method `target` says that it takes the next piece of its
/// receiver's data (`Next`, `Token`, `ReadRecord`), and so is called until there is
/// none. One that does all at once (`Parse`, `ReadAll`) may not be made to be called
/// twice.
pub fn reads_on(target: &GoFunc) -> bool {
    let name = target.name.as_str();
    let word = name
        .char_indices()
        .skip(1)
        .find(|(_, c)| !c.is_ascii_lowercase());
    let (word, rest) = name.split_at(word.map_or(name.len(), |(at, _)| at));
    target.is_method
        && match word {
            "Next" => true,
            "Token" => rest.is_empty(),
            "Raw" => rest == "Token",
            "Decode" | "Read" | "Scan" => {
                let at_once = ["All", "Dir", "File", "From"];
                rest != "At" && !at_once.iter().any(|all| rest.starts_with(all))
            }
            _ => false,
        }
}

/// Whether the method `target` is one for a constructor's data, by its name and by
/// having no parameter for any of its own.
fn is_read_through_its_receiver(target: &GoFunc) -> bool {
    target.is_method
        && (name_is_parser(&target.name) || reads_on(target))
        && (is_read(target) || !target.params.iter().any(|p| is_byte_channel(&p.ty)))
}

/// Whether the rank of one of a file's `functions` hangs on a constructor that is not
/// among them, but may be in another file of the package.
pub fn lacks_a_constructor(functions: &[GoFunc]) -> bool {
    functions.iter().any(|f| {
        f.is_exported
            && is_read_through_its_receiver(f)
            && data_constructors(f, functions).next().is_none()
    })
}

/// Whether `func` is a constructor by its name, and is given data.
pub fn is_data_constructor(func: &GoFunc) -> bool {
    result_types(func)
        .first()
        .is_some_and(|made| is_constructor_of(func, made.trim_start_matches('*')))
        && func.params.iter().any(|p| is_byte_channel(&p.ty))
}

fn receiver_base(func: &GoFunc) -> Option<&str> {
    func.receiver_type
        .as_deref()
        .map(str::trim)
        .map(|receiver| receiver.trim_start_matches('*').trim())
        .filter(|receiver| !receiver.is_empty())
}

/// Find the public byte-input method that prepares a zero-argument stateful
/// target on the same receiver. Kept deliberately narrow: the target must be a
/// terminal operation and the feeder must have exactly one raw-input parameter.
/// This captures command/parser state machines without guessing arbitrary method
/// sequences or fabricating callbacks.
pub fn find_stateful_byte_feeder<'a>(
    target: &GoFunc,
    functions: &'a [GoFunc],
) -> Option<&'a GoFunc> {
    if !target.is_method || !target.params.is_empty() {
        return None;
    }
    let target_name = target.name.to_ascii_lowercase();
    if ![
        "execute", "executec", "run", "process", "parse", "decode", "load",
    ]
    .contains(&target_name.as_str())
    {
        return None;
    }
    let receiver = receiver_base(target)?;
    functions.iter().find(|candidate| {
        let feeder_name = candidate.name.to_ascii_lowercase();
        candidate.is_method
            && candidate.is_exported
            && receiver_base(candidate) == Some(receiver)
            && candidate.params.len() == 1
            && is_byte_channel(&candidate.params[0].ty)
            && (feeder_name.starts_with("set")
                || feeder_name.starts_with("feed")
                || feeder_name.starts_with("input")
                || feeder_name.starts_with("push"))
    })
}

fn name_is_parser(name: &str) -> bool {
    const KW: &[&str] = &[
        "parse",
        "decode",
        "unmarshal",
        "read",
        "load",
        "scan",
        "lex",
        "tokenize",
        "unpack",
        "from",
        "deserialize",
    ];
    crate::name_semantics::has_action_stem(name, KW)
}

fn name_is_getter_or_writer(lower: &str) -> bool {
    lower.starts_with("get")
        || lower.starts_with("set")
        || lower.starts_with("write")
        || lower.starts_with("marshal")
        || lower.starts_with("encode")
        || lower == "string"
}

fn is_registry_mutator(lower: &str) -> bool {
    lower.starts_with("add")
        || lower.starts_with("register")
        || lower.starts_with("mark")
        || lower.starts_with("bind")
        || lower.starts_with("use")
}

fn is_opaque_or_callback(ty: &str) -> bool {
    let t = ty.trim();
    t == "interface{}" || t == "any" || t.starts_with("func(") || t.starts_with("func (")
}

fn score(f: &GoFunc, stateful: bool, reads_on: bool) -> (GoScoreBreakdown, InputReachability) {
    let mut b = GoScoreBreakdown::default();
    let lower = f.name.to_ascii_lowercase();
    let has_channel = f.params.iter().any(|p| is_byte_channel(&p.ty));
    if has_channel {
        b.byte_channel_param = 30;
    } else {
        b.no_byte_channel = -25;
    }
    if name_is_parser(&f.name) {
        b.parser_name = 25;
    }
    if (1..=3).contains(&f.params.len()) {
        b.arity_in_sweet_spot = 10;
    }
    if f.is_method {
        b.needs_receiver = -10;
    } else {
        b.free_function = 8;
    }
    if name_is_getter_or_writer(&lower) {
        b.getter_or_writer_name = -20;
    }
    if is_registry_mutator(&lower) || f.params.iter().any(|p| is_opaque_or_callback(&p.ty)) {
        b.registry_or_opaque_surface = -25;
    }
    if stateful {
        b.stateful_byte_feeder = 105;
    }
    if reads_on && !has_channel {
        b.data_constructor = 105;
    }
    b.total = b.byte_channel_param
        + b.parser_name
        + b.arity_in_sweet_spot
        + b.free_function
        + b.needs_receiver
        + b.getter_or_writer_name
        + b.registry_or_opaque_surface
        + b.no_byte_channel
        + b.stateful_byte_feeder
        + b.data_constructor;
    let reach = if has_channel || stateful || reads_on {
        InputReachability::AttackerReachable
    } else {
        InputReachability::ReachabilityUnproven
    };
    (b, reach)
}

#[cfg(test)]
mod tests {
    use super::*;
    use go_parser::parse_go_functions;

    fn rank(src: &str) -> Vec<GoTarget> {
        rank_go_targets(&parse_go_functions(src).unwrap())
    }

    #[test]
    fn byte_parser_outranks_and_drops_unexported() {
        let t = rank(
            "package p\nfunc ParseDoc(data []byte) error { return nil }\nfunc Compute(n int) int { return n }\nfunc internal(s string) {}\n",
        );
        let names: Vec<&str> = t.iter().map(|x| x.name.as_str()).collect();
        assert!(names.contains(&"ParseDoc"));
        assert!(!names.contains(&"internal"), "unexported dropped");
        assert_eq!(t[0].name, "ParseDoc");
        assert_eq!(
            t[0].input_reachability,
            InputReachability::AttackerReachable
        );
        assert!(t[0].is_static);
    }

    #[test]
    fn free_function_outranks_method() {
        let t = rank("package p\nfunc Parse(data []byte) {}\nfunc (d *D) Parse(data []byte) {}\n");
        let free = t.iter().find(|x| x.name == "Parse" && x.is_static).unwrap();
        let method = t
            .iter()
            .find(|x| x.name == "Parse" && !x.is_static)
            .unwrap();
        assert!(free.score > method.score);
    }

    /// `NewDecoder(r).Decode(&v)` is how Go reads a stream: the method's own
    /// parameters say nothing of it.
    #[test]
    fn a_method_that_reads_on_in_its_constructors_data_ranks_with_the_parsers() {
        let source = "package p\n\
             func NewDecoder(r io.Reader) *Decoder { return nil }\n\
             func (d *Decoder) Decode(v any) error { return nil }\n\
             func (d *Decoder) SetStrict(on bool) {}\n\
             func NewScanner(src string, depth int) (s *Scanner, err error) { return }\n\
             func (s *Scanner) Next() Token { return 0 }\n\
             func (s *Scanner) Read(p []byte) (int, error) { return 0, nil }\n\
             func NewEncoder(w io.Writer) *Encoder { return nil }\n\
             func (e *Encoder) Next() error { return nil }\n\
             func OpenReader(path string) (*Reader, error) { return nil, nil }\n\
             func (r *Reader) Next() error { return nil }\n\
             func Compute(n int) int { return n }\n";
        let functions = parse_go_functions(source).unwrap();
        let constructor = |name: &str, receiver: &str| {
            let target = functions
                .iter()
                .find(|f| f.name == name && f.receiver_type.as_deref() == Some(receiver))
                .unwrap();
            let first = data_constructors(target, &functions).next();
            first.map(|f| f.name.as_str())
        };
        assert_eq!(constructor("Decode", "*Decoder"), Some("NewDecoder"));
        assert_eq!(constructor("Next", "*Scanner"), Some("NewScanner"));
        assert_eq!(constructor("Read", "*Scanner"), Some("NewScanner"));
        assert_eq!(
            constructor("Next", "*Encoder"),
            None,
            "it is given a writer"
        );
        assert_eq!(constructor("Next", "*Reader"), None, "it opens a file");
        let ranked = rank(source);
        let score = |name: &str| ranked.iter().find(|t| t.name == name).unwrap();
        assert!(score("Decode").score > score("NewDecoder").score);
        assert!(score("Decode").score > score("Compute").score);
        assert!(score("SetStrict").score < 0);
        assert_eq!(
            score("Decode").input_reachability,
            InputReachability::AttackerReachable
        );

        // The constructor can be in another file of the package.
        let (constructors, methods): (Vec<_>, Vec<_>) =
            functions.iter().cloned().partition(|f| !f.is_method);
        assert!(
            !lacks_a_constructor(&functions[..3]),
            "{:?}",
            &functions[..3]
        );
        assert!(lacks_a_constructor(&methods));
        assert!(constructors.iter().any(is_data_constructor));
        let alone = rank_go_targets(&methods);
        let beside = rank_go_targets_beside(&methods, &constructors);
        assert_eq!(beside.len(), methods.len());
        let score = |ranked: &[GoTarget]| ranked.iter().find(|t| t.name == "Decode").unwrap().score;
        assert_eq!(score(&beside), score(&ranked));
        assert!(score(&alone) < 0);
    }

    /// One that takes the next piece is called again; one that does all of its work
    /// at once may close or free what it was given, and is not.
    #[test]
    fn a_method_reads_on_when_it_takes_the_next_piece() {
        let source =
            |name: &str| format!("package p\nfunc (d *D) {name}() error {{ return nil }}\n");
        for (names, expected) in [
            (
                &[
                    "Next",
                    "NextToken",
                    "Token",
                    "Decode",
                    "DecodeElement",
                    "RawToken",
                    "Scan",
                ][..],
                true,
            ),
            (&["Read", "ReadRecord", "ReadByte", "Decode2"], true),
            (
                &["Parse", "Load", "Unmarshal", "Tokenize", "LoadFactor"],
                false,
            ),
            (
                &["ReadAll", "ReadAt", "ReadFile", "DecodeAll", "TokenCount"],
                false,
            ),
            (&["Reader", "Decoded", "Scanned", "Peek"], false),
        ] {
            for name in names {
                let function = &parse_go_functions(&source(name)).unwrap()[0];
                assert_eq!(reads_on(function), expected, "{name}");
            }
        }
    }

    #[test]
    fn the_types_of_the_results_are_told_with_and_without_names() {
        for (returns, expected) in [
            ("", &[][..]),
            ("error", &["error"]),
            ("(int, error)", &["int", "error"]),
            ("(n int, err error)", &["int", "error"]),
            ("(a, b int, err error)", &["int", "int", "error"]),
            (
                "(Pair[string, int], error)",
                &["Pair[string, int]", "error"],
            ),
            (
                "(func(a, b int) int, error)",
                &["func(a, b int) int", "error"],
            ),
            (
                "(next func() bool, stop func())",
                &["func() bool", "func()"],
            ),
            (
                "(struct{ A, B int }, error)",
                &["struct{ A, B int }", "error"],
            ),
            (
                "(<-chan int, map[string]int)",
                &["<-chan int", "map[string]int"],
            ),
            ("(c chan int, _ interface{})", &["chan int", "interface{}"]),
            ("func(a, b int) int", &["func(a, b int) int"]),
        ] {
            let source = format!("package p\nfunc F() {returns} {{ panic(0) }}\n");
            let function = &parse_go_functions(&source).unwrap()[0];
            assert_eq!(result_types(function), expected, "{returns}");
        }
    }

    #[test]
    fn the_bytes_of_a_read_are_where_the_data_goes() {
        for (signature, expected) in [
            ("Read(p []byte) (n int, err error)", true),
            ("ReadAt(p []byte, off int64) (int, error)", true),
            ("ReadInto(p []byte) error", true),
            ("Read(src []byte) error", false),
            ("ReadFrame(data []byte) (int, error)", false),
        ] {
            let source = format!("package p\nfunc (d *D) {signature} {{ return }}\n");
            let function = &parse_go_functions(&source).unwrap()[0];
            assert_eq!(is_read(function), expected, "{signature}");
        }
    }

    #[test]
    fn parser_outranks_registry_setter_with_opaque_value() {
        let t = rank(
            "package p\n\
             func AddTemplateFunc(name string, tmpl interface{}) {}\n\
             func ParseCommand(line string) {}\n",
        );
        assert_eq!(t[0].name, "ParseCommand");
        let setter = t.iter().find(|x| x.name == "AddTemplateFunc").unwrap();
        assert!(t[0].score > setter.score);
        assert!(setter.breakdown.registry_or_opaque_surface < 0);
    }

    #[test]
    fn download_is_not_scored_as_a_load_parser() {
        let t = rank(
            "package p\n\
             func DownloadAudio(url string) {}\n\
             func ParseAudio(data []byte) {}\n",
        );
        assert_eq!(t[0].name, "ParseAudio");
        assert_eq!(
            t.iter()
                .find(|target| target.name == "DownloadAudio")
                .unwrap()
                .breakdown
                .parser_name,
            0
        );
    }

    /// #399: `MustParseHash` panics on whatever `ParseHash` rejects, by
    /// contract, so it ranks below `ParseHash`; the name alone ties them.
    #[test]
    fn a_must_wrapper_ranks_below_its_counterpart() {
        let t = rank(
            "package p\n\
             func MustParseHash(s string) Hash { return Hash{} }\n\
             func ParseHash(s string) (Hash, error) { return Hash{}, nil }\n\
             func RenderPage(s string) {}\n",
        );
        let names: Vec<&str> = t.iter().map(|x| x.name.as_str()).collect();
        let at = |name: &str| names.iter().position(|n| *n == name).unwrap();
        assert!(at("ParseHash") < at("MustParseHash"), "{names:?}");
        let must = &t[at("MustParseHash")];
        let plain = &t[at("ParseHash")];
        assert!(must.score <= plain.score - MUST_WRAPPER_PENALTY, "{t:#?}");
        assert_eq!(must.breakdown.must_wrapper, must.score - plain.score);
        assert_eq!(plain.breakdown.must_wrapper, 0);
        assert_eq!(must.score, must.breakdown.total);
    }

    /// A `Must` function with no counterpart beside it, a wrapper whose
    /// counterpart is a method of another receiver, and a name that only
    /// starts with `Must` keep their scores.
    #[test]
    fn a_must_function_without_a_counterpart_keeps_its_score() {
        let t = rank(
            "package p\n\
             func MustParseUUID(s string) UUID { return UUID{} }\n\
             func (d *Decoder) ParseTag(s string) error { return nil }\n\
             func MustParseTag(s string) Tag { return Tag{} }\n\
             func Mustache(s string) string { return s }\n",
        );
        for target in &t {
            assert_eq!(target.breakdown.must_wrapper, 0, "{target:#?}");
        }
        assert!(is_must_function_name("Must"));
        assert!(is_must_function_name("MustCompile"));
        assert!(!is_must_function_name("Mustache"));
        assert!(!is_must_function_name("mustParse"));
    }

    #[test]
    fn stateful_execute_outranks_its_argument_feeder_and_registry_helpers() {
        let t = rank(
            "package p\n\
             type Command struct{}\n\
             func (c *Command) SetArgs(args []string) {}\n\
             func (c *Command) Execute() error { return nil }\n\
             func AddTemplateFunc(name string, value interface{}) {}\n",
        );
        assert_eq!(t[0].name, "Execute");
        assert_eq!(
            t[0].input_reachability,
            InputReachability::AttackerReachable
        );
        assert!(t[0].breakdown.stateful_byte_feeder > 0);
    }
}
