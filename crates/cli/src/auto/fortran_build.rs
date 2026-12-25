// SPDX-License-Identifier: Apache-2.0

//! Fortran harness build (M3.5) — see [`crate::auto::fortran`] for the strategy.
//!
//! Step 0 for a `Lang::Fortran` candidate: compile the `.f90`/`.f` with
//! `gfortran -fsanitize=address -fsanitize-coverage=trace-pc -fcheck=all` (ASan
//! catches memory corruption with the exact `.f90:line`, `-fcheck` adds Fortran
//! runtime checks, `trace-pc` feeds a coverage hook the glue defines), generate a
//! `LLVMFuzzerTestOneInput` glue that calls the routine via the gfortran C ABI
//! (`name_`, args by reference, a hidden `size_t` length per character arg), and
//! build+link on the passthrough C fork-server path with `-lgfortran`.
//!
//! On native Windows (#327) the gfortran is MinGW-w64's, which ships no
//! AddressSanitizer: the objects are compiled with `-fcheck=bounds,pointer`
//! instead, the link wraps gfortran's runtime-error entry so a failed check
//! is a crash rather than an `exit(2)` input rejection, MinGW's gcc builds
//! the C driver and glue (clang's would be MSVC's ABI and runtime), and the
//! harness records [`WINDOWS_SANITIZER_LIMIT`] for the findings' fidelity.

use crate::auto::candidate::Candidate;
use crate::auto::fortran::{FortranArg, FortranArgKind, FortranResult};
use std::path::{Path, PathBuf};
use std::process::Command;

pub enum FortranBuildResult {
    Built,
    Skip(String),
    Failed(String),
}

/// The memory oracle every Fortran object is compiled with: AddressSanitizer,
/// or on native Windows, where MinGW's gfortran has none, gfortran's own
/// bounds and pointer checks.
const MEMORY_CHECK: &str = if cfg!(windows) {
    "-fcheck=bounds,pointer"
} else {
    "-fsanitize=address"
};

/// The harness-dir file a harness built without sanitizers writes, holding
/// why; its findings' fidelity takes it as the sanitizers' reason.
pub(crate) const SANITIZER_LIMIT_RECORD: &str = "bhf_sanitizer_limit.txt";

/// What a native Windows Fortran harness records in [`SANITIZER_LIMIT_RECORD`].
pub(crate) const WINDOWS_SANITIZER_LIMIT: &str =
    "none (toolchain limit): MinGW-w64's gfortran ships no AddressSanitizer; gfortran's \
     bounds and pointer checks (-fcheck=bounds,pointer) stood in for it";

/// The C flags a native Windows Fortran harness's driver and glue build with:
/// the Makefile's gcc flags without the sanitizers MinGW's gcc lacks. The
/// COBOL lane builds with them there too.
pub(crate) const WINDOWS_C_FLAGS: &str = "-O1 -g -fsanitize-coverage=trace-pc,trace-cmp";

/// The C compiler a native Windows Fortran harness links with: MinGW's gcc
/// beside the gfortran on PATH, which shares its ABI and runtime, else `gcc`.
fn mingw_gcc() -> PathBuf {
    std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path).find(|dir| dir.join("gfortran.exe").is_file())
        })
        .map(|dir| dir.join("gcc.exe"))
        .filter(|gcc| gcc.is_file())
        .unwrap_or_else(|| PathBuf::from("gcc"))
}

/// The lines of a failed build that say what failed when none names a link
/// problem: make's own `Error N`, and a shell's `not found` for a compiler it
/// could not run.
fn build_failure_lines(output: &str) -> String {
    output
        .lines()
        .filter(|l| l.to_ascii_lowercase().contains("error") || l.contains("not found"))
        .take(3)
        .collect::<Vec<_>>()
        .join("; ")
}

/// `path` as make's recipe shell can run it: a POSIX `sh` (w64devkit's or
/// MSYS's make) reads `\` as an escape, and `cmd.exe` takes `/` as well.
pub(crate) fn make_command_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// A stable, per-project `.mod` directory under the work dir (keyed on the source
/// root), shared across every harness of the project so the module graph is built
/// once.
fn fortran_module_dir(work_dir: &Path, source_root: &Path) -> PathBuf {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    source_root.hash(&mut hasher);
    work_dir.join(format!("fortran_modules_{:016x}", hasher.finish()))
}

/// Whether `path` is a Fortran source file by extension (free or fixed form).
fn is_fortran_source(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("f90" | "f95" | "f03" | "f08" | "f" | "for" | "f77" | "ftn")
    )
}

/// Cheap check that a file DEFINES at least one module (`MODULE name`, not
/// `MODULE PROCEDURE` / `USE`), so the pre-compile only spends time on module
/// providers.
fn file_defines_module(path: &Path) -> bool {
    let Ok(src) = std::fs::read_to_string(path) else {
        return false;
    };
    src.lines().any(|l| {
        let t = l.trim_start().to_ascii_lowercase();
        if let Some(rest) = t.strip_prefix("module ") {
            let next = rest.trim_start();
            !next.starts_with("procedure")
        } else {
            false
        }
    })
}

/// Collect up to `budget` module-defining Fortran files under `root`, skipping
/// build/VCS/test directories.
fn collect_module_files(root: &Path, budget: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= budget {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !matches!(
                    name.as_str(),
                    ".git"
                        | "build"
                        | "target"
                        | "node_modules"
                        | ".fpm"
                        | "test"
                        | "tests"
                        | "example"
                        | "examples"
                        | "doc"
                        | "docs"
                        | "bench"
                ) {
                    stack.push(p);
                }
            } else if is_fortran_source(&p) && file_defines_module(&p) {
                out.push(p);
                if out.len() >= budget {
                    break;
                }
            }
        }
    }
    out
}

/// Pre-compile the project's module-defining Fortran files into a shared directory
/// so a target that `USE`s a sibling module both COMPILES (finds the `.mod`
/// interface) and LINKS (the module's `.o` provides its procedures). Modern Fortran
/// is module-heavy (fortran-lang/stdlib, fpm), so without this most real Fortran is
/// un-fuzzable. Best-effort and cached: each file is compiled to `<stem>.o` with the
/// SAME instrumentation as the target (ASan + trace-pc/cmp) so the objects link and
/// their code is covered; a fixpoint loop retries files whose USEd modules weren't
/// available yet (resolving the dependency DAG without parsing `USE` graphs),
/// stopping when a round makes no progress. Files needing external deps stay
/// unresolved — the target build then fails cleanly, as before.
fn precompile_project_modules(source_root: &Path, moddir: &Path) {
    let marker = moddir.join(".bhf_modules_done");
    if marker.exists() {
        return;
    }
    if std::fs::create_dir_all(moddir).is_err() {
        return;
    }
    let mut remaining = collect_module_files(source_root, 2000);
    for _ in 0..12 {
        if remaining.is_empty() {
            break;
        }
        let before = remaining.len();
        remaining.retain(|f| {
            let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("mod");
            let obj = moddir.join(format!("{stem}.o"));
            let ok = crate::command_output::output_with_timeout(
                Command::new("gfortran")
                    .args(["-O1", "-g", MEMORY_CHECK])
                    .arg("-fsanitize-coverage=trace-pc,trace-cmp")
                    .arg("-cpp")
                    .arg("-ffree-line-length-none")
                    .arg("-J")
                    .arg(moddir)
                    .arg("-I")
                    .arg(moddir)
                    .arg("-c")
                    .arg(f)
                    .arg("-o")
                    .arg(&obj),
                std::time::Duration::from_secs(30 * 60),
            )
            .map(|o| o.status.success() && obj.is_file())
            .unwrap_or(false);
            !ok // keep only the ones that still failed
        });
        if remaining.len() == before {
            break; // no progress — the rest need external deps / flags
        }
    }
    let _ = std::fs::write(&marker, "");
}

/// The pre-compiled project module objects to link into a harness, EXCLUDING the
/// one built from the target's own file (which the harness compiles separately —
/// linking both would duplicate its module's symbols).
fn project_module_objects(moddir: &Path, target_src: &Path) -> Vec<PathBuf> {
    let target_stem = target_src.file_stem().and_then(|s| s.to_str());
    let Ok(rd) = std::fs::read_dir(moddir) else {
        return Vec::new();
    };
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("o"))
        .filter(|p| p.file_stem().and_then(|s| s.to_str()) != target_stem)
        .collect()
}

/// The procedures a Fortran file defines, as the symbols gfortran emits for
/// them (lowercased name + trailing underscore, the default calling convention).
///
/// FORTRAN 77 codebases — LAPACK, BLAS, NASTRAN, most numerical libraries — are
/// free subroutines in one-procedure-per-file layouts with no MODULE anywhere,
/// so the module pre-compile finds nothing and every harness fails to link on
/// the routines its target calls. Indexing definitions by symbol makes those
/// callees resolvable.
fn defined_symbols(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in source.lines() {
        // Fixed-form comment: `C`, `c`, `*`, or `!` in column 1.
        let mut chars = line.chars();
        if matches!(chars.next(), Some('C' | 'c' | '*' | '!')) {
            continue;
        }
        let lowered = line.to_ascii_lowercase();
        let trimmed = lowered.trim_start();
        // A continuation of a statement, or the END of a procedure, defines
        // nothing.
        if trimmed.starts_with("end") || trimmed.contains("!") && trimmed.starts_with('!') {
            continue;
        }
        for keyword in ["subroutine ", "function "] {
            let Some(at) = trimmed.find(keyword) else {
                continue;
            };
            // `end subroutine`, `module procedure`, and a call inside a comment
            // are not definitions. Only a prefix of type/attribute words may
            // precede the keyword.
            let before = trimmed[..at].trim();
            if !before.split_whitespace().all(is_procedure_prefix_word) {
                continue;
            }
            let rest = trimmed[at + keyword.len()..].trim_start();
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            out.push(format!("{name}_"));
            break;
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Words allowed between the start of a statement and `SUBROUTINE`/`FUNCTION`
/// in a definition: type specifiers and procedure attributes. Anything else
/// (`end`, `call`, `use`) means this is not a definition.
fn is_procedure_prefix_word(word: &str) -> bool {
    let word = word.trim_end_matches(['(', ')', ',']);
    matches!(
        word,
        "recursive"
            | "pure"
            | "elemental"
            | "impure"
            | "module"
            | "real"
            | "integer"
            | "logical"
            | "complex"
            | "character"
            | "double"
            | "precision"
            | "type"
            | "class"
            | "" // `double precision function` splits into two words
    ) || word.starts_with("real*")
        || word.starts_with("integer*")
        || word.starts_with("complex*")
        || word.starts_with("character*")
}

/// Symbol -> defining source file, for every Fortran file under the project.
/// Bounded so a huge tree cannot make indexing dominate the run.
fn build_symbol_index(
    root: &Path,
    file_budget: usize,
) -> std::collections::HashMap<String, PathBuf> {
    let mut index = std::collections::HashMap::new();
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        if scanned >= file_budget {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !matches!(
                    name.as_str(),
                    ".git" | "build" | "target" | "node_modules" | ".fpm" | "doc" | "docs"
                ) {
                    stack.push(path);
                }
                continue;
            }
            if !is_fortran_source(&path) {
                continue;
            }
            scanned += 1;
            if scanned >= file_budget {
                break;
            }
            let Ok(source) = std::fs::read_to_string(&path) else {
                continue;
            };
            for symbol in defined_symbols(&source) {
                // First definition wins: a project's own source outranks a copy
                // vendored deeper in the tree (the walk starts at the root).
                index.entry(symbol).or_insert_with(|| path.clone());
            }
        }
    }
    index
}

/// Symbols the linker could not resolve, from either GNU ld or lld output.
fn undefined_symbols(linker_output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in linker_output.lines() {
        for needle in ["undefined reference to ", "undefined symbol: "] {
            let Some(at) = line.find(needle) else {
                continue;
            };
            let rest = line[at + needle.len()..].trim();
            let name: String = rest
                .trim_start_matches(['`', '\'', '"'])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn have_gfortran() -> bool {
    Command::new("gfortran")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// The directory holding `libgfortran.so`, for the harness link. `None`
/// when gfortran does not know it (it then prints the bare name, as MinGW's
/// does, whose gcc links its own runtime without being told where).
fn gfortran_libdir() -> Option<String> {
    let out = Command::new("gfortran")
        .arg("-print-file-name=libgfortran.so")
        .output()
        .ok()?;
    let path = String::from_utf8_lossy(&out.stdout);
    let path = path.trim();
    Path::new(path)
        .parent()
        .map(|d| d.to_string_lossy().into_owned())
        .filter(|dir| !dir.is_empty())
}

/// gfortran default ABI: lowercase the name and append a trailing underscore.
/// The gfortran C-ABI symbol for a procedure. An external (top-level) procedure is
/// `name_`; a MODULE-contained procedure is `__<module>_MOD_<name>` (gfortran's
/// name mangling) — most modern Fortran procedures live in a `module … contains`
/// block, so without this they are un-callable and the whole module lane is limited.
fn abi_symbol(name: &str, module: Option<&str>) -> String {
    match module {
        Some(m) => format!(
            "__{}_MOD_{}",
            m.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        ),
        None => format!("{}_", name.to_ascii_lowercase()),
    }
}

/// The glue: `LLVMFuzzerTestOneInput` drives every dummy argument, plus a
/// weak `__sanitizer_cov_trace_pc` hook (gfortran emits trace-pc) that feeds
/// the shared edge map when the glue is linked without bhf's driver, whose own
/// hook counts hits too.
pub(crate) fn glue_source(
    entry: &str,
    args: &[FortranArg],
    result: FortranResult,
    array_wrapper: bool,
) -> String {
    let primary = args
        .iter()
        .position(|a| {
            matches!(
                a.kind,
                FortranArgKind::CharBuffer { .. } | FortranArgKind::CharArray { .. }
            )
        })
        .unwrap_or(0);
    // A length operand: an integer named *LEN*/*N*/*SIZE*/*COUNT*, else the integer
    // right after the primary buffer.
    let len_idx = args
        .iter()
        .position(|a| {
            matches!(a.kind, FortranArgKind::Integer) && {
                let u = a.name.to_ascii_uppercase();
                u.contains("LEN") || u == "N" || u.contains("SIZE") || u.contains("COUNT")
            }
        })
        .or_else(|| {
            let n = primary + 1;
            args.get(n)
                .filter(|a| matches!(a.kind, FortranArgKind::Integer))
                .map(|_| n)
        });

    const BUFSZ: usize = 65536;
    let mut decls = String::new();
    let mut fills = String::new();
    let mut frees = String::new();
    let mut call_args: Vec<String> = Vec::new();
    let mut hidden_lengths: Vec<String> = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let var = format!("bhf_a{i}");
        match a.kind {
            FortranArgKind::CharArray { .. } if array_wrapper => {
                decls.push_str(&format!(
                    "    char *{var} = (char *)malloc(Size ? Size : 1);\n"
                ));
                fills.push_str(&format!(
                    "    if (!{var}) return 0;\n    if (Size) memcpy({var}, Data, Size);\n    bhf_primary_len = Size;\n"
                ));
                frees.push_str(&format!("    free({var});\n"));
                call_args.push(var);
            }
            FortranArgKind::CharBuffer { len } => {
                if i == primary && len == 0 {
                    // Assumed-length `CHARACTER*(*)`: the hidden length IS the byte
                    // count, so heap-allocate to the EXACT input size — a real
                    // out-of-bounds access (relative to that length) lands in ASan's
                    // redzone, which a static over-allocated buffer would hide.
                    decls.push_str(&format!(
                        "    char *{var} = (char *)malloc(Size ? Size : 1);\n"
                    ));
                    fills.push_str(&format!(
                        "    if (!{var}) return 0;\n    if (Size) memcpy({var}, Data, Size);\n    bhf_primary_len = Size;\n"
                    ));
                    frees.push_str(&format!("    free({var});\n"));
                    hidden_lengths.push("(size_t)bhf_primary_len".to_owned());
                } else if i == primary {
                    // Fixed `CHARACTER*K`: the callee addresses `buf(1:K)`, so the
                    // buffer MUST be K bytes even when the fuzz input is shorter —
                    // allocating only `Size` and passing hidden length K overran the
                    // buffer (heap-overflow FALSE POSITIVE, NASTRAN `NASOPN` on a
                    // `CHARACTER*80` arg with a 0-byte input). Allocate exactly K
                    // (so a real `buf(K+1)` still hits the redzone), fill up to K
                    // fuzz bytes, and space-pad the rest (Fortran blank-fill).
                    decls.push_str(&format!("    char *{var} = (char *)malloc({len});\n"));
                    fills.push_str(&format!(
                        "    if (!{var}) return 0;\n    memset({var}, ' ', {len});\n    bhf_primary_len = Size < {len} ? Size : {len};\n    if (bhf_primary_len) memcpy({var}, Data, bhf_primary_len);\n"
                    ));
                    frees.push_str(&format!("    free({var});\n"));
                    hidden_lengths.push(format!("(size_t){len}"));
                } else {
                    decls.push_str(&format!("    static char {var}[{BUFSZ}];\n"));
                    fills.push_str(&format!("    memset({var}, ' ', sizeof {var});\n"));
                    // A non-primary fixed len=K fits the large static buffer; an
                    // assumed-length one uses the primary byte count.
                    if len == 0 {
                        hidden_lengths.push("(size_t)bhf_primary_len".to_owned());
                    } else {
                        hidden_lengths.push(format!("(size_t){len}"));
                    }
                }
                call_args.push(var.clone());
            }
            FortranArgKind::Integer => {
                decls.push_str(&format!("    int {var} = 0;\n"));
                if Some(i) == len_idx {
                    fills.push_str(&format!("    {var} = (int)bhf_primary_len;\n"));
                }
                call_args.push(format!("&{var}"));
            }
            // A Derived arg only reaches here for a NON-primary operand of an
            // otherwise-fuzzable procedure (a Derived on the target itself makes it
            // un-fuzzable and it is never built); pass a zeroed scratch like Other.
            FortranArgKind::CharArray { .. } | FortranArgKind::Other | FortranArgKind::Derived => {
                decls.push_str(&format!("    static unsigned char {var}[256];\n"));
                fills.push_str(&format!("    memset({var}, 0, sizeof {var});\n"));
                call_args.push(format!("(void *){var}"));
            }
        }
    }
    let mut all_args = call_args;
    all_args.extend(hidden_lengths);
    let extern_params: Vec<&str> = args
        .iter()
        .map(|a| match a.kind {
            FortranArgKind::CharBuffer { .. } | FortranArgKind::CharArray { .. } => "char *",
            FortranArgKind::Integer => "int *",
            FortranArgKind::Other | FortranArgKind::Derived => "void *",
        })
        .collect();
    let hidden_count = if array_wrapper {
        0
    } else {
        args.iter()
            .filter(|a| matches!(a.kind, FortranArgKind::CharBuffer { .. }))
            .count()
    };
    let mut extern_sig: Vec<String> = extern_params.iter().map(|s| s.to_string()).collect();
    for _ in 0..hidden_count {
        extern_sig.push("size_t".to_owned());
    }
    if array_wrapper {
        extern_sig.push("size_t".to_owned());
        all_args.push("Size".to_owned());
    }
    // A `character`-returning function's gfortran C ABI prepends a hidden result
    // argument the caller must supply (verified empirically). Two forms:
    match result {
        // NonChar drives the plain `void` ABI; Unsupported never reaches here (an
        // array-char result makes the procedure non-fuzzable), but is handled defensively.
        FortranResult::NonChar | FortranResult::Unsupported => {}
        FortranResult::ValueChar { fixed_len } => {
            // `void f(char* result, size_t result_len, <args…>)`. The glue allocates a
            // blank-initialised result buffer (Fortran strings are space-padded) sized
            // generously — the declared constant length, at least 4× the input (headroom
            // for a spec-expression that expands the input), floored and capped — so the
            // callee writes its result in bounds, and passes its true size as the length.
            let res_alloc = format!(
                "\x20   size_t bhf_res_len = (size_t)Size * 4;\n\
                 \x20   if (bhf_res_len < 4096) bhf_res_len = 4096;\n\
                 \x20   if (bhf_res_len < {fixed_len}u) bhf_res_len = {fixed_len}u;\n\
                 \x20   bhf_res_len += 256;\n\
                 \x20   if (bhf_res_len > (1u << 22)) bhf_res_len = (1u << 22);\n\
                 \x20   char *bhf_res = (char *)malloc(bhf_res_len);\n\
                 \x20   if (!bhf_res) return 0;\n\
                 \x20   memset(bhf_res, ' ', bhf_res_len);\n"
            );
            decls.push_str(&res_alloc);
            frees.push_str("    free(bhf_res);\n");
            all_args.insert(0, "bhf_res_len".to_owned());
            all_args.insert(0, "bhf_res".to_owned());
            extern_sig.insert(0, "size_t".to_owned());
            extern_sig.insert(0, "char *".to_owned());
        }
        FortranResult::AllocChar => {
            // `void f(char** data, size_t* len, <args…>)` — the callee `malloc`s the
            // result (deferred-length `character(len=:), allocatable`), stores the
            // pointer + length, and the glue frees it. No expansion-overflow risk.
            let res_alloc = "\x20   char *bhf_res_data = 0;\n\
                 \x20   size_t bhf_res_len = 0;\n";
            decls.push_str(res_alloc);
            frees.push_str("    free(bhf_res_data);\n");
            all_args.insert(0, "&bhf_res_len".to_owned());
            all_args.insert(0, "&bhf_res_data".to_owned());
            extern_sig.insert(0, "size_t *".to_owned());
            extern_sig.insert(0, "char **".to_owned());
        }
    }
    glue_file(
        entry,
        &extern_sig,
        &decls,
        &fills,
        &all_args.join(", "),
        &frees,
    )
}

/// The glue's C file: `extern void entry(extern_sig)`, the trace-pc hook and
/// `LLVMFuzzerTestOneInput` running `decls`, `fills`, `entry(call)` and
/// `frees`.
fn glue_file(
    entry: &str,
    extern_sig: &[String],
    decls: &str,
    fills: &str,
    call: &str,
    frees: &str,
) -> String {
    let extern_sig = if extern_sig.is_empty() {
        "void".to_owned()
    } else {
        extern_sig.join(", ")
    };

    format!(
        "/* SPDX-License-Identifier: Apache-2.0 */\n\
         /* bhf Fortran glue: drives {entry} from fuzzer bytes. */\n\
         /* {marker}: LLVMFuzzerTestOneInput below is bhf's, not the project's. */\n\
         #include <stdint.h>\n\
         #include <stdlib.h>\n\
         #include <string.h>\n\
         #ifdef _WIN32\n\
         #include <stdarg.h>\n\
         #include <stdio.h>\n\
         #define WIN32_LEAN_AND_MEAN\n\
         #include <windows.h>\n\
         #else\n\
         #include <unistd.h>\n\
         #include <fcntl.h>\n\
         #include <sys/mman.h>\n\
         #endif\n\
         extern void {entry}({extern_sig});\n\
         extern void bhf_target_enter(void);\n\
         #ifdef _WIN32\n\
         /* Native Windows: MinGW's gfortran has no AddressSanitizer, so its bounds\n\
         \x20* and pointer checks (-fcheck=bounds,pointer) are the memory oracle. A\n\
         \x20* failed check prints its message and exits 2, which bhf reads as an\n\
         \x20* input rejection; the link wraps it (--wrap=_gfortran_runtime_error_at)\n\
         \x20* to print the same message and end the process as bhf's driver ends a\n\
         \x20* faulting one: its BHF_CRASH line and exit code (BHF_WIN_CRASH_EXIT).\n\
         \x20* Raising the exception instead would not do: MinGW's runtime resumes\n\
         \x20* after an array-bounds exception. The driver defines the trace-pc hook. */\n\
         void __wrap__gfortran_runtime_error_at(const char *where, const char *message, ...) {{\n\
         \x20   va_list args;\n\
         \x20   fprintf(stderr, \"%s\\nFortran runtime error: \", where);\n\
         \x20   va_start(args, message); vfprintf(stderr, message, args); va_end(args);\n\
         \x20   fprintf(stderr, \"\\nBHF_CRASH code=0x%lx\\n\", (unsigned long)EXCEPTION_ARRAY_BOUNDS_EXCEEDED);\n\
         \x20   fflush(stderr);\n\
         \x20   TerminateProcess(GetCurrentProcess(), 0x39);\n\
         }}\n\
         #else\n\
         /* gfortran instruments with -fsanitize-coverage=trace-pc (no guard). This\n\
         \x20* hook writes into the shared edge map the engine reads (BHF_COV_SHM) when\n\
         \x20* the glue is linked without bhf's driver, which has its own. ASan reports\n\
         \x20* memory bugs directly, so no exit() interposition is needed (unlike the\n\
         \x20* COBOL lane). */\n\
         #define BHF_COV_BITS (1u << 16)\n\
         static unsigned char *bhf_cov = 0;\n\
         static int bhf_cov_init = 0;\n\
         __attribute__((no_sanitize(\"coverage\"))) static void bhf_cov_open(void) {{\n\
         \x20   const char *p = getenv(\"BHF_COV_SHM\"); bhf_cov_init = 1;\n\
         \x20   if (!p || !*p) return;\n\
         \x20   int fd = open(p, O_RDWR | O_CREAT, 0600); if (fd < 0) return;\n\
         \x20   if (ftruncate(fd, BHF_COV_BITS) == 0) {{ void *m = mmap(0, BHF_COV_BITS, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); if (m != MAP_FAILED) bhf_cov = (unsigned char *)m; }}\n\
         \x20   close(fd);\n\
         }}\n\
         /* WEAK: the bhf C driver also defines this hook (it serves the\n\
          * GCC-family trace-pc builds), and two strong definitions in one link\n\
          * is a hard error that failed EVERY Fortran target. Weak here means the\n\
          * driver's richer version wins when it is linked, and this one still\n\
          * provides coverage when the glue is built standalone. */\n\
         __attribute__((weak)) __attribute__((no_sanitize(\"coverage\"))) void __sanitizer_cov_trace_pc(void) {{\n\
         \x20   if (!bhf_cov_init) bhf_cov_open();\n\
         \x20   if (!bhf_cov) return;\n\
         \x20   /* Relative to this program, which every process loads somewhere else. */\n\
         \x20   uintptr_t pc = (uintptr_t)__builtin_return_address(0) - (uintptr_t)&bhf_cov_open;\n\
         \x20   unsigned h = ((unsigned)(pc * 2654435761u) >> 4) & (BHF_COV_BITS - 1);\n\
         \x20   bhf_cov[h] = 1;\n\
         }}\n\
         #endif\n\
         int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {{\n\
         \x20   size_t bhf_primary_len = 0; (void)bhf_primary_len; (void)Data;\n\
         {decls}\
         {fills}\
         \x20   bhf_target_enter();\n\
         \x20   {entry}({call});\n\
         {frees}\
         \x20   return 0;\n\
         }}\n",
        marker = crate::replay::GENERATED_ENTRY_MARKER,
    )
}

/// The glue of a `BIND(C)` procedure (#235): C calls it by its binding
/// name with the C ABI, so an assumed- or explicit-size array dummy (and a
/// `character(kind=c_char)` one) is a bare pointer to the input, a `VALUE`
/// integer is passed by value, and no character dummy has a hidden length.
/// The input length goes to the integer named like a length, else the one
/// after the buffer. `None` when a `VALUE` dummy is not an integer: its C type
/// is not known here.
pub(crate) fn bind_c_glue_source(entry: &str, args: &[FortranArg]) -> Option<String> {
    let is_buffer = |a: &FortranArg| {
        matches!(
            a.kind,
            FortranArgKind::CharBuffer { .. } | FortranArgKind::CharArray { .. }
        )
    };
    let primary = args.iter().position(is_buffer)?;
    let len_idx = args
        .iter()
        .position(|a| {
            matches!(a.kind, FortranArgKind::Integer) && {
                let u = a.name.to_ascii_uppercase();
                u.contains("LEN") || u == "N" || u.contains("SIZE") || u.contains("COUNT")
            }
        })
        .or_else(|| {
            args.get(primary + 1)
                .filter(|a| matches!(a.kind, FortranArgKind::Integer))
                .map(|_| primary + 1)
        });
    let (mut decls, mut fills, mut frees) = (String::new(), String::new(), String::new());
    let mut call_args = Vec::new();
    let mut extern_sig = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let var = format!("bhf_a{i}");
        match a.kind {
            _ if a.by_value && !matches!(a.kind, FortranArgKind::Integer) => return None,
            FortranArgKind::CharBuffer { .. } | FortranArgKind::CharArray { .. }
                if i == primary =>
            {
                // Exactly the input's bytes, so a read past them lands in
                // ASan's redzone.
                decls.push_str(&format!(
                    "    char *{var} = (char *)malloc(Size ? Size : 1);\n"
                ));
                fills.push_str(&format!(
                    "    if (!{var}) return 0;\n    if (Size) memcpy({var}, Data, Size);\n    bhf_primary_len = Size;\n"
                ));
                frees.push_str(&format!("    free({var});\n"));
                call_args.push(var);
                extern_sig.push("char *".to_owned());
            }
            FortranArgKind::Integer => {
                decls.push_str(&format!("    int {var} = 0;\n"));
                if Some(i) == len_idx {
                    fills.push_str(&format!(
                        "    {var} = Size > 0x7fffffff ? 0x7fffffff : (int)Size;\n"
                    ));
                }
                if a.by_value {
                    call_args.push(var);
                    extern_sig.push("int".to_owned());
                } else {
                    call_args.push(format!("&{var}"));
                    extern_sig.push("int *".to_owned());
                }
            }
            _ => {
                decls.push_str(&format!("    static unsigned char {var}[256];\n"));
                fills.push_str(&format!("    memset({var}, 0, sizeof {var});\n"));
                call_args.push(format!("(void *){var}"));
                extern_sig.push("void *".to_owned());
            }
        }
    }
    Some(glue_file(
        entry,
        &extern_sig,
        &decls,
        &fills,
        &call_args.join(", "),
        &frees,
    ))
}

fn array_wrapper_source(proc: &crate::auto::fortran::FortranProc) -> Option<String> {
    let module = proc.module.as_deref()?;
    let [arg] = proc.args.as_slice() else {
        return None;
    };
    if !matches!(arg.kind, FortranArgKind::CharArray { len: 1 })
        || !matches!(proc.result, FortranResult::AllocChar)
    {
        return None;
    }
    Some(format!(
        "! SPDX-License-Identifier: Apache-2.0\n\
         ! Generated ABI adapter: construct the compiler's assumed-shape descriptor\n\
         ! in Fortran, then expose a stable C pointer+length boundary to the fuzzer.\n\
         module bhf_array_wrapper_mod\n\
         \x20 use iso_c_binding\n\
         \x20 use {module}, only: bhf_target => {target}\n\
         \x20 implicit none\n\
         contains\n\
         \x20 subroutine bhf_fortran_array_entry(data, count) bind(C, name=\"bhf_fortran_array_entry\")\n\
         \x20   type(c_ptr), value :: data\n\
         \x20   integer(c_size_t), value :: count\n\
         \x20   character(kind=c_char), pointer :: input(:)\n\
         \x20   character(len=:), allocatable :: output\n\
         \x20   call c_f_pointer(data, input, [int(count)])\n\
         \x20   output = bhf_target(input)\n\
         \x20 end subroutine bhf_fortran_array_entry\n\
         end module bhf_array_wrapper_mod\n",
        target = proc.name,
    ))
}

fn compile_array_wrapper(source: &Path, object: &Path, hdir: &Path, moddir: &Path) -> bool {
    crate::command_output::output_with_timeout(
        Command::new("gfortran")
            .args(["-O1", "-g", MEMORY_CHECK])
            .arg("-fsanitize-coverage=trace-pc,trace-cmp")
            .arg("-ffree-line-length-none")
            .arg("-J")
            .arg(hdir)
            .arg("-I")
            .arg(hdir)
            .arg("-I")
            .arg(moddir)
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(object),
        std::time::Duration::from_secs(10 * 60),
    )
    .map(|output| output.status.success() && object.is_file())
    .unwrap_or(false)
}

/// Build the Fortran harness for `candidate` into `harnesses/<harness_id>/`.
pub fn build_fortran_harness(
    candidate: &Candidate,
    work_dir: &Path,
    harness_id: &str,
    source_root: &Path,
) -> FortranBuildResult {
    if !have_gfortran() {
        return FortranBuildResult::Skip(
            "no `gfortran` toolchain found; install gfortran to fuzz Fortran".to_owned(),
        );
    }
    // Build the project's module graph once (cached) so a target that USEs a
    // sibling module compiles — otherwise gfortran fails with "Cannot open module
    // file 'x.mod'" and modern module-heavy Fortran is entirely un-fuzzable.
    let moddir = fortran_module_dir(work_dir, source_root);
    precompile_project_modules(source_root, &moddir);
    let hdir = crate::auto::layout::harness_dir(work_dir, harness_id);
    if let Err(e) = std::fs::create_dir_all(&hdir) {
        return FortranBuildResult::Failed(format!("create {}: {e}", hdir.display()));
    }

    let source = match crate::source_text::read_source_text(&candidate.source_path) {
        Ok(s) => s,
        Err(e) => return FortranBuildResult::Failed(format!("read Fortran source: {e}")),
    };
    let procs = crate::auto::fortran::parse_fortran(&source);
    let proc = procs
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&candidate.name))
        .or_else(|| procs.first());
    let Some(proc) = proc.filter(|p| p.is_fuzzable()) else {
        return FortranBuildResult::Skip(format!(
            "{}: no fuzzable character argument",
            candidate.name
        ));
    };

    // Compile the Fortran to an instrumented object (ASan + trace-pc + runtime checks),
    // UNLESS the target's own file was already compiled as a project module object with
    // the SAME instrumentation — then reuse it. A large single-file library (M_strings
    // is a 12k-line file with dozens of targets) otherwise recompiles the whole file
    // once per target, which dominates the campaign wall-clock. `project_module_objects`
    // already EXCLUDES the target file's `.o`, so linking the reused object here adds no
    // duplicate symbols.
    let target_stem = candidate.source_path.file_stem().and_then(|s| s.to_str());
    let precompiled_o = target_stem.map(|s| moddir.join(format!("{s}.o")));
    let fortran_o = if let Some(reused) = precompiled_o.filter(|p| p.is_file()) {
        reused
    } else {
        let fortran_o = hdir.join("fortran_target.o");
        // ASan (not `-fcheck`) is the memory oracle: `-fcheck=all` would exit(2) on a
        // bounds error before the raw access, which bhf classifies as an input
        // rejection; letting the raw out-of-bounds access happen surfaces it as a genuine
        // ASan crash with the exact `.f90:line`. trace-pc/trace-cmp feed the engine.
        let compiled = crate::command_output::output_with_timeout(
            Command::new("gfortran")
                .args(["-O1", "-g", MEMORY_CHECK])
                .arg("-fsanitize-coverage=trace-pc,trace-cmp")
                .arg("-cpp")
                .arg("-ffree-line-length-none")
                // Write generated `.mod` module files into the harness dir (via -J) instead
                // of polluting the current working directory; find self-referential modules
                // (-I hdir) plus the pre-compiled PROJECT module graph (-I moddir) so a
                // target `USE`ing a sibling module builds.
                .arg("-J")
                .arg(&hdir)
                .arg("-I")
                .arg(&hdir)
                .arg("-I")
                .arg(&moddir)
                .arg("-c")
                .arg(&candidate.source_path)
                .arg("-o")
                .arg(&fortran_o),
            std::time::Duration::from_secs(30 * 60),
        );
        match compiled {
            Ok(o) if o.status.success() && fortran_o.is_file() => {}
            Ok(o) => {
                return FortranBuildResult::Failed(format!(
                    "gfortran compile failed: {}",
                    String::from_utf8_lossy(&o.stderr)
                        .lines()
                        .filter(|l| l.to_ascii_lowercase().contains("error"))
                        .take(3)
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
            Err(e) => return FortranBuildResult::Failed(format!("spawn gfortran: {e}")),
        }
        fortran_o
    };

    // #235: a BIND(C) procedure is called from C by its binding name; only
    // an assumed-shape dummy would still need a descriptor.
    let bind_c = proc
        .bind_c
        .as_deref()
        .filter(|_| !proc.args.iter().any(|arg| arg.assumed_shape));
    let has_array_arg = bind_c.is_none()
        && proc
            .args
            .iter()
            .any(|arg| matches!(arg.kind, FortranArgKind::CharArray { .. }));
    let mut wrapper_object = None;
    let entry = if let Some(name) = bind_c {
        name.to_owned()
    } else if has_array_arg {
        let Some(wrapper) = array_wrapper_source(proc) else {
            return FortranBuildResult::Skip(format!(
                "{}: character-array dummy needs a Fortran descriptor; automatic \
                 bind(C) adaptation currently supports one len=1 array returning \
                 an allocatable character string",
                candidate.name
            ));
        };
        let wrapper_source = hdir.join("bhf_array_wrapper.f90");
        let wrapper_o = hdir.join("bhf_array_wrapper.o");
        if let Err(error) = std::fs::write(&wrapper_source, wrapper) {
            return FortranBuildResult::Failed(format!("write Fortran array wrapper: {error}"));
        }
        if !compile_array_wrapper(&wrapper_source, &wrapper_o, &hdir, &moddir) {
            return FortranBuildResult::Failed(
                "gfortran failed to compile the assumed-shape array ABI wrapper".to_owned(),
            );
        }
        wrapper_object = Some(wrapper_o);
        "bhf_fortran_array_entry".to_owned()
    } else {
        abi_symbol(&proc.name, proc.module.as_deref())
    };
    let glue_c = hdir.join("fortran_glue.c");
    let glue_result = if has_array_arg {
        FortranResult::NonChar
    } else {
        proc.result
    };
    let glue = match bind_c {
        Some(_) => match bind_c_glue_source(&entry, &proc.args) {
            Some(glue) => glue,
            None => {
                return FortranBuildResult::Skip(format!(
                    "{}: a BIND(C) VALUE dummy that is not an integer",
                    candidate.name
                ))
            }
        },
        None => glue_source(&entry, &proc.args, glue_result, has_array_arg),
    };
    if let Err(e) = std::fs::write(&glue_c, glue) {
        return FortranBuildResult::Failed(format!("write glue: {e}"));
    }

    // Link the pre-compiled project module objects so a target `USE`ing a sibling
    // module resolves that module's procedures (its `.o` provides them). The target's
    // own object is compiled above; exclude its module `.o` to avoid a duplicate.
    let mut target_sources = vec![fortran_o.clone(), glue_c.clone()];
    if let Some(wrapper) = wrapper_object {
        target_sources.push(wrapper);
    }
    target_sources.extend(project_module_objects(&moddir, &candidate.source_path));

    let gen_result = harness_gen::c_generate::generate_c_direct_harness(
        harness_gen::c_generate::GenerateCDirectArgs {
            environment: None,
            harness_id: harness_id.to_owned(),
            output_dir: hdir.clone(),
            source_path: candidate.source_path.clone(),
            target: c_parser::CFunction {
                name: "LLVMFuzzerTestOneInput".to_owned(),
                line: 0,
                return_type: "int".to_owned(),
                params: Vec::new(),
                is_static: false,
                foreign_guard: None,
                variadic: false,
            },
            params: Vec::new(),
            return_type: "int".to_owned(),
            target_includes: Vec::new(),
            target_includes_dirs: Vec::new(),
            target_sources,
            compile_flags: Vec::new(),
            target_declared_in_header: false,
            c_runtime_include: crate::generate_harness::locate_c_runtime(),
            type_defs: Vec::new(),
            result_cleanup: None,
            lifecycle: Vec::new(),
            drive_plan: None,
            decoder_limits: harness_gen::c_decoders::DecoderLimits::default(),
            force: false,
        },
    );
    if let Err(e) = gen_result {
        return FortranBuildResult::Failed(format!("generate C driver: {e}"));
    }

    let mut ldflags = String::new();
    if let Some(dir) = gfortran_libdir() {
        ldflags.push_str(&format!("-L{dir} "));
    }
    if cfg!(windows) {
        // gfortran's runtime-error entry, as the glue's comment says, and
        // its runtime linked in, so the harness runs without MinGW's DLLs.
        ldflags.push_str("-static -Wl,--wrap=_gfortran_runtime_error_at ");
    }
    ldflags.push_str("-lgfortran -lquadmath -lm");
    // How each Fortran object of the link was compiled, so `bhf capsule` can
    // rebuild it from source: the project's module objects, the target, the
    // array wrapper.
    let module_sources: std::collections::HashMap<String, PathBuf> =
        collect_module_files(source_root, 2000)
            .into_iter()
            .filter_map(|file| Some((file.file_stem()?.to_str()?.to_owned(), file)))
            .collect();
    let mut recorded: Vec<(PathBuf, PathBuf, &[&str])> = Vec::new();
    for object in project_module_objects(&moddir, &candidate.source_path) {
        let source = object
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| module_sources.get(stem));
        if let Some(source) = source {
            recorded.push((object.clone(), source.clone(), FORTRAN_FLAGS));
        }
    }
    recorded.push((fortran_o, candidate.source_path.clone(), FORTRAN_FLAGS));
    if has_array_arg {
        recorded.push((
            hdir.join("bhf_array_wrapper.o"),
            hdir.join("bhf_array_wrapper.f90"),
            WRAPPER_FLAGS,
        ));
    }
    link_with_project_closure(
        &hdir,
        &ldflags,
        &moddir,
        source_root,
        &candidate.source_path,
        recorded,
    )
}

/// The flags every Fortran object of a harness is compiled with (the target,
/// the project's modules); [`compile_dependency`] adds
/// `-fallow-argument-mismatch`.
const FORTRAN_FLAGS: &[&str] = &[
    "-O1",
    "-g",
    MEMORY_CHECK,
    "-fsanitize-coverage=trace-pc,trace-cmp",
    "-cpp",
    "-ffree-line-length-none",
];
const CLOSURE_FLAGS: &[&str] = &[
    "-O1",
    "-g",
    MEMORY_CHECK,
    "-fsanitize-coverage=trace-pc,trace-cmp",
    "-cpp",
    "-ffree-line-length-none",
    "-fallow-argument-mismatch",
];
const WRAPPER_FLAGS: &[&str] = &[
    "-O1",
    "-g",
    MEMORY_CHECK,
    "-fsanitize-coverage=trace-pc,trace-cmp",
    "-ffree-line-length-none",
];

/// Record how each Fortran object linked into the harness was compiled
/// (`fortran-build.json`), so a capsule rebuilds them from source.
fn write_build_record(hdir: &Path, objects: &[(PathBuf, PathBuf, &[&str])]) {
    let objects: Vec<serde_json::Value> = objects
        .iter()
        .map(|(object, source, flags)| {
            serde_json::json!({"object": object, "source": source, "flags": flags})
        })
        .collect();
    let record = serde_json::json!({"schema_version": 1, "objects": objects});
    if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
        let _ = std::fs::write(hdir.join("fortran-build.json"), bytes);
    }
}

/// Link the harness, pulling in the project's own procedures as the linker asks
/// for them.
///
/// A FORTRAN 77 target calls sibling routines that live in other files with no
/// module to announce them (LAPACK's `CBDSQR` calls `XERBLA`, `SLASR`, `CSROT`).
/// Pre-compiling the whole project to find them would cost minutes on a tree
/// like LAPACK, so instead each failed link names its undefined symbols, those
/// are resolved against an index of the project's definitions, only the files
/// that define them are compiled, and the link is retried. Each round pulls in
/// the next layer of callees, so the closure converges without ever parsing a
/// call graph.
fn link_with_project_closure(
    hdir: &Path,
    base_ldflags: &str,
    moddir: &Path,
    source_root: &Path,
    target_src: &Path,
    mut recorded: Vec<(PathBuf, PathBuf, &[&str])>,
) -> FortranBuildResult {
    const MAX_ROUNDS: usize = 8;
    let main_bin = crate::auto::layout::harness_exe(hdir, "main");
    let mut extra_objects: Vec<PathBuf> = Vec::new();
    let mut index: Option<std::collections::HashMap<String, PathBuf>> = None;
    let mut last_output = String::new();
    let mut unresolved: Vec<String> = Vec::new();

    for _round in 0..MAX_ROUNDS {
        let mut ldflags = String::from(base_ldflags);
        for obj in &extra_objects {
            ldflags.push(' ');
            ldflags.push_str(&obj.display().to_string());
        }
        let mut make = Command::new("make");
        make.current_dir(hdir).env("AUTO_EXTRA_LDFLAGS", &ldflags);
        if cfg!(windows) {
            make.env("CC", make_command_path(&mingw_gcc()))
                .env("BHF_CC_FAMILY", "gcc")
                .env(crate::build::MAKE_BHF_CFLAGS, WINDOWS_C_FLAGS);
        }
        let built = crate::command_output::output_with_timeout(
            &mut make,
            std::time::Duration::from_secs(30 * 60),
        );
        let output = match built {
            Ok(o) if o.status.success() && main_bin.is_file() => {
                write_build_record(hdir, &recorded);
                crate::build::record_lane_ldflags(hdir, &ldflags);
                if cfg!(windows) {
                    let _ =
                        std::fs::write(hdir.join(SANITIZER_LIMIT_RECORD), WINDOWS_SANITIZER_LIMIT);
                }
                return FortranBuildResult::Built;
            }
            Ok(o) => {
                let mut text = String::from_utf8_lossy(&o.stderr).to_string();
                text.push_str(&String::from_utf8_lossy(&o.stdout));
                text
            }
            Err(e) => return FortranBuildResult::Failed(format!("spawn make: {e}")),
        };
        last_output = output;

        let missing = undefined_symbols(&last_output);
        if missing.is_empty() {
            break; // a compile error, not a link closure problem
        }
        let index = index.get_or_insert_with(|| build_symbol_index(source_root, 12_000));
        let target_stem = target_src.file_stem().and_then(|s| s.to_str());
        let mut added = false;
        unresolved.clear();
        for symbol in &missing {
            let Some(source) = index.get(symbol) else {
                unresolved.push(symbol.clone());
                continue;
            };
            let stem = source.file_stem().and_then(|s| s.to_str()).unwrap_or("dep");
            if Some(stem) == target_stem {
                continue; // the target's own object is already linked
            }
            let obj = moddir.join(format!("closure_{stem}.o"));
            if extra_objects.contains(&obj) {
                continue;
            }
            if !obj.is_file() && !compile_dependency(source, &obj, moddir) {
                unresolved.push(symbol.clone());
                continue;
            }
            recorded.push((obj.clone(), source.clone(), CLOSURE_FLAGS));
            extra_objects.push(obj);
            added = true;
        }
        if !added {
            break; // nothing new to offer the linker; report honestly below
        }
    }

    let detail = if !unresolved.is_empty() {
        let shown: Vec<&str> = unresolved.iter().take(6).map(String::as_str).collect();
        let more = unresolved.len().saturating_sub(shown.len());
        format!(
            "unresolved external symbol(s): {}{}",
            shown.join(", "),
            if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            }
        )
    } else {
        // Keep the lines that say what failed: a bare "linker command failed"
        // names nothing, and the undefined-reference lines do not contain the
        // word "error" at all.
        let lines: Vec<&str> = last_output
            .lines()
            .filter(|l| {
                l.contains("undefined reference")
                    || l.contains("undefined symbol")
                    // `ld: multiple definition of ...` carries no "error" token,
                    // so a filter keyed on that word reported only clang's
                    // content-free "linker command failed" summary.
                    || l.contains("multiple definition")
                    || (l.contains("error") && !l.contains("linker command failed"))
            })
            .take(3)
            .collect();
        if lines.is_empty() {
            build_failure_lines(&last_output)
        } else {
            lines.join("; ")
        }
    };
    FortranBuildResult::Failed(format!("Fortran harness build failed: {detail}"))
}

/// Compile one project Fortran file into the shared object directory with the
/// same instrumentation as the target, so linking it keeps coverage working.
fn compile_dependency(source: &Path, obj: &Path, moddir: &Path) -> bool {
    crate::command_output::output_with_timeout(
        Command::new("gfortran")
            .args(["-O1", "-g", MEMORY_CHECK])
            .arg("-fsanitize-coverage=trace-pc,trace-cmp")
            .arg("-cpp")
            .arg("-ffree-line-length-none")
            .arg("-fallow-argument-mismatch")
            .arg("-J")
            .arg(moddir)
            .arg("-I")
            .arg(moddir)
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(obj),
        std::time::Duration::from_secs(10 * 60),
    )
    .map(|o| o.status.success() && obj.is_file())
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arg(name: &str, kind: FortranArgKind) -> FortranArg {
        FortranArg {
            name: name.to_owned(),
            kind,
            by_value: false,
            assumed_shape: false,
        }
    }

    #[test]
    fn fixed_form_procedure_definitions_are_indexed_by_link_symbol() {
        // LAPACK-shaped fixed form: a comment block, then the definition.
        let lapack = "\
*> \\brief CBDSQR
      SUBROUTINE CBDSQR( UPLO, N, NCVT, NRU, NCC, D, E, VT, LDVT )
      CALL XERBLA( 'CBDSQR', -INFO )
      END
      REAL             FUNCTION SLAMCH( CMACH )
      END
      INTEGER FUNCTION ILAENV( ISPEC, NAME )
      END
      DOUBLE PRECISION FUNCTION DLAMCH( CMACH )
      END
";
        let symbols = defined_symbols(lapack);
        for want in ["cbdsqr_", "slamch_", "ilaenv_", "dlamch_"] {
            assert!(symbols.contains(&want.to_owned()), "{want} in {symbols:?}");
        }
        // A CALL is not a definition, and neither is an END.
        assert!(!symbols.iter().any(|s| s == "xerbla_"), "{symbols:?}");

        // Free-form, with attributes and a module procedure.
        let modern = "\
module m
contains
  pure elemental function scale_it(x) result(y)
  end function scale_it
  recursive subroutine walk(node)
  end subroutine walk
end module m
";
        let symbols = defined_symbols(modern);
        assert!(symbols.contains(&"scale_it_".to_owned()), "{symbols:?}");
        assert!(symbols.contains(&"walk_".to_owned()), "{symbols:?}");
    }

    #[test]
    fn a_compiler_path_reaches_make_with_forward_slashes() {
        assert_eq!(
            make_command_path(Path::new(r"C:\Strawberry\c\bin\gcc.exe")),
            "C:/Strawberry/c/bin/gcc.exe"
        );
        assert_eq!(make_command_path(Path::new("gcc")), "gcc");
    }

    #[test]
    fn a_build_that_could_not_run_its_compiler_says_so() {
        let output = "sh: C:Strawberrycbingcc.exe: not found\n\
                      make: *** [Makefile:353: bhf_driver.o] Error 127\n";
        let detail = build_failure_lines(output);
        assert!(detail.contains("not found"), "{detail}");
        assert!(detail.contains("Error 127"), "{detail}");
    }

    #[test]
    fn undefined_symbols_are_parsed_from_both_linkers() {
        let gnu = "/usr/bin/ld: main.o: in function `LLVMFuzzerTestOneInput':\n\
                   glue.c:(.text+0x2a): undefined reference to `xerbla_'\n\
                   glue.c:(.text+0x4c): undefined reference to `slasr_'\n\
                   clang: error: linker command failed with exit code 1";
        assert_eq!(undefined_symbols(gnu), vec!["slasr_", "xerbla_"]);

        let lld = "ld.lld: error: undefined symbol: dlamch_\n>>> referenced by glue.c";
        assert_eq!(undefined_symbols(lld), vec!["dlamch_"]);

        assert!(undefined_symbols("everything linked fine").is_empty());
    }

    #[test]
    fn symbol_index_maps_a_symbol_to_the_file_that_defines_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(
            root.join("xerbla.f"),
            "      SUBROUTINE XERBLA( SRNAME, INFO )\n      END\n",
        )
        .expect("write");
        std::fs::create_dir_all(root.join("SRC")).expect("mkdir");
        std::fs::write(
            root.join("SRC/cbdsqr.f"),
            "      SUBROUTINE CBDSQR( UPLO )\n      CALL XERBLA( 'X', 1 )\n      END\n",
        )
        .expect("write");
        // A build directory must not shadow the project's own source.
        std::fs::create_dir_all(root.join("build")).expect("mkdir");
        std::fs::write(
            root.join("build/xerbla.f"),
            "      SUBROUTINE XERBLA( SRNAME )\n      END\n",
        )
        .expect("write");

        let index = build_symbol_index(root, 100);
        assert_eq!(index.get("xerbla_"), Some(&root.join("xerbla.f")));
        assert_eq!(index.get("cbdsqr_"), Some(&root.join("SRC/cbdsqr.f")));
    }

    #[test]
    fn abi_symbol_lowercases_and_underscores() {
        assert_eq!(abi_symbol("Scan", None), "scan_");
        assert_eq!(abi_symbol("COUNT_IT", None), "count_it_");
        // A module-contained procedure uses gfortran's __module_MOD_name mangling.
        assert_eq!(
            abi_symbol("count_vowels", Some("utils_mod")),
            "__utils_mod_MOD_count_vowels"
        );
    }

    #[test]
    fn glue_drives_buffer_len_and_hidden_length() {
        let args = vec![
            arg("BUF", FortranArgKind::CharBuffer { len: 0 }),
            arg("N", FortranArgKind::Integer),
        ];
        let g = glue_source("scan_", &args, FortranResult::NonChar, false);
        // extern has 2 explicit args + 1 hidden size_t for the character arg.
        assert!(g.contains("extern void scan_(char *, int *, size_t);"));
        // Assumed-length: hidden length is the byte count; N gets it too.
        assert!(g.contains("scan_(bhf_a0, &bhf_a1, (size_t)bhf_primary_len);"));
        assert!(g.contains("bhf_a1 = (int)bhf_primary_len;"));
        assert!(g.contains("bhf_primary_len = Size;"));
        assert!(g.contains("char *bhf_a0 = (char *)malloc(Size ? Size : 1)"));
        // trace-pc coverage hook present.
        assert!(g.contains("void __sanitizer_cov_trace_pc(void)"));
        assert!(
            g.contains("bhf_target_enter();\n    scan_(bhf_a0, &bhf_a1, (size_t)bhf_primary_len);")
        );
    }

    #[test]
    fn glue_fixed_length_char_buffer_is_sized_to_the_declared_length() {
        // A fixed `CHARACTER*80` primary arg (NASTRAN `NASOPN`): the callee addresses
        // `buf(1:80)`, so the buffer MUST be 80 bytes even for a short/empty input —
        // allocating only `Size` and passing hidden length 80 overran it (ASan
        // heap-overflow FALSE POSITIVE).
        let args = vec![arg("DSN", FortranArgKind::CharBuffer { len: 80 })];
        let g = glue_source("nasopn_", &args, FortranResult::NonChar, false);
        assert!(g.contains("char *bhf_a0 = (char *)malloc(80);"));
        assert!(g.contains("memset(bhf_a0, ' ', 80);"));
        assert!(g.contains("bhf_primary_len = Size < 80 ? Size : 80;"));
        // Hidden length still the declared 80, now matched by the buffer.
        assert!(g.contains("nasopn_(bhf_a0, (size_t)80);"));
        assert!(!g.contains("malloc(Size ? Size : 1)"));
    }

    #[test]
    fn glue_assumed_length_uses_byte_count_as_hidden_len() {
        let args = vec![arg("S", FortranArgKind::CharBuffer { len: 0 })];
        let g = glue_source("f_", &args, FortranResult::NonChar, false);
        assert!(g.contains("extern void f_(char *, size_t);"));
        assert!(g.contains("f_(bhf_a0, (size_t)bhf_primary_len);"));
    }

    #[test]
    fn glue_value_char_function_prepends_result_buffer_pair() {
        // fortran-csv-module `lowercase_string(str) result(s)` where `s` is a
        // fixed/assumed-length CHARACTER: gfortran's ABI is `void f(char* result,
        // size_t result_len, char* str, size_t str_len)`. Without the hidden result
        // pair the fuzz buffer lands in the result slot and `str` is a garbage pointer
        // -> OOB read/SEGV false positive.
        let args = vec![arg("STR", FortranArgKind::CharBuffer { len: 0 })];
        let g = glue_source(
            "__csv_utilities_MOD_lowercase_string",
            &args,
            FortranResult::ValueChar { fixed_len: 0 },
            false,
        );
        // Hidden result pair (char*, size_t) is prepended to BOTH the extern and call.
        assert!(g.contains(
            "extern void __csv_utilities_MOD_lowercase_string(char *, size_t, char *, size_t);"
        ));
        assert!(g.contains("__csv_utilities_MOD_lowercase_string(bhf_res, bhf_res_len, bhf_a0, (size_t)bhf_primary_len);"));
        // Result buffer is allocated, blank-filled, and freed.
        assert!(g.contains("char *bhf_res = (char *)malloc(bhf_res_len);"));
        assert!(g.contains("memset(bhf_res, ' ', bhf_res_len);"));
        assert!(g.contains("free(bhf_res);"));
    }

    #[test]
    fn glue_alloc_char_function_passes_and_frees_callee_allocated_result() {
        // M_strings `upper(str) result(output)` where `output` is
        // `character(len=:), allocatable`: gfortran's ABI is `void f(char** data,
        // size_t* len, char* str, size_t str_len)` — the callee mallocs the result. The
        // glue passes address-of pointers and frees the callee-allocated buffer.
        let args = vec![arg("STR", FortranArgKind::CharBuffer { len: 0 })];
        let g = glue_source(
            "__m_strings_MOD_upper",
            &args,
            FortranResult::AllocChar,
            false,
        );
        assert!(g.contains("extern void __m_strings_MOD_upper(char **, size_t *, char *, size_t);"));
        assert!(g.contains(
            "__m_strings_MOD_upper(&bhf_res_data, &bhf_res_len, bhf_a0, (size_t)bhf_primary_len);"
        ));
        assert!(g.contains("char *bhf_res_data = 0;"));
        assert!(g.contains("free(bhf_res_data);"));
        // The callee allocates; the glue must NOT pre-allocate a result buffer here.
        assert!(!g.contains("malloc(bhf_res_len)"));
    }

    #[test]
    fn assumed_shape_character_array_uses_fortran_descriptor_wrapper() {
        let proc = crate::auto::fortran::FortranProc {
            name: "arrstr".to_owned(),
            line: 1,
            args: vec![arg("ARRAY", FortranArgKind::CharArray { len: 1 })],
            module: Some("functional".to_owned()),
            public: true,
            result: FortranResult::AllocChar,
            bind_c: None,
        };
        let wrapper = array_wrapper_source(&proc).expect("supported wrapper");
        assert!(wrapper.contains("use functional, only: bhf_target => arrstr"));
        assert!(wrapper.contains("call c_f_pointer(data, input, [int(count)])"));
        assert!(wrapper.contains("output = bhf_target(input)"));

        let glue = glue_source(
            "bhf_fortran_array_entry",
            &proc.args,
            FortranResult::NonChar,
            true,
        );
        assert!(glue.contains("extern void bhf_fortran_array_entry(char *, size_t);"));
        assert!(glue.contains("malloc(Size ? Size : 1)"));
        assert!(glue.contains("bhf_fortran_array_entry(bhf_a0, Size);"));
        assert!(!glue.contains("(size_t)1"));
    }

    /// #235: C calls a BIND(C) procedure directly: the buffer is the
    /// input's exact bytes, the `VALUE` length is the input size by value, and
    /// no hidden character length follows.
    #[test]
    fn bind_c_glue_passes_the_buffer_and_its_length_by_value() {
        let mut n = arg("N", FortranArgKind::Integer);
        n.by_value = true;
        let args = [arg("BUF", FortranArgKind::CharArray { len: 1 }), n];
        let glue = bind_c_glue_source("parse_rec", &args).expect("glue");
        assert!(
            glue.contains("extern void parse_rec(char *, int);"),
            "{glue}"
        );
        assert!(glue.contains("parse_rec(bhf_a0, bhf_a1);"), "{glue}");
        assert!(glue.contains("malloc(Size ? Size : 1)"), "{glue}");
        assert!(
            glue.contains("bhf_a1 = Size > 0x7fffffff ? 0x7fffffff : (int)Size;"),
            "{glue}"
        );
        assert!(!glue.contains("size_t)"), "no hidden length: {glue}");

        // A length by reference is a pointer.
        let args = [
            arg("BUF", FortranArgKind::CharArray { len: 1 }),
            arg("LEN", FortranArgKind::Integer),
        ];
        let glue = bind_c_glue_source("rd", &args).expect("glue");
        assert!(glue.contains("extern void rd(char *, int *);"), "{glue}");
        assert!(glue.contains("rd(bhf_a0, &bhf_a1);"), "{glue}");

        // A by-value real has a C type the lane does not know.
        let mut x = arg("X", FortranArgKind::Other);
        x.by_value = true;
        assert_eq!(
            bind_c_glue_source("f", &[arg("BUF", FortranArgKind::CharArray { len: 1 }), x]),
            None
        );
    }
}
