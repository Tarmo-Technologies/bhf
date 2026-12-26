// SPDX-License-Identifier: Apache-2.0

//! Recognise a C/C++ compiler driver from its name.
//!
//! A compile database, a captured build, or an operator setting names a
//! compiler in many spellings: `gcc`, `g++-12`, `/usr/bin/aarch64-linux-gnu-gcc`,
//! `x86_64-w64-mingw32-g++.exe`, `clang-18`, `C:/LLVM/bin/clang.exe`,
//! `cl.exe`, `clang-cl`. Every
//! place that needs to know which driver it is uses this one normalisation —
//! lowercase the file name, drop a `.exe` suffix, drop a trailing numeric
//! version (`-12`, `-18.1`), then drop a target-triple prefix — so a check that
//! accepts a name and a check that picks flags for it can never disagree.
//!
//! The name is only a fallback. The generated Makefile asks the compiler itself
//! (`$(CC) -dM -E`) which family it belongs to, since a renamed or wrapped
//! compiler says nothing about itself in its name.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// The flag dialect a compiler speaks, as far as bhf's instrumentation cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompilerFamily {
    /// Clang (and clang-based drivers): inline 8-bit counters on Linux and
    /// Windows and `trace-pc-guard` elsewhere, the `function`/`vptr` UBSan
    /// checks, libFuzzer.
    Clang,
    /// GCC (native or cross): `trace-pc` coverage and no `function` check.
    Gcc,
    /// The MSVC command-line dialect: `cl.exe`, and `clang-cl` when it is the
    /// harness compiler. Coverage is SanitizerCoverage's inline 8-bit counters
    /// (the form MSVC implements), there is no UBSan, and the harness build goes
    /// through bhf's `bhf-cl` front end, which spells the generated Makefile's
    /// GCC-style command lines the way `cl` reads them.
    Msvc,
}

/// Clang's coverage for a harness that runs on Linux: the target counts each of
/// its edges in a byte of its own memory, which bhf's driver adds to the shared
/// maps after every input, and keeps the deepest stack frame it reached. A call
/// into the driver for every edge ([`CLANG_GUARD_COVERAGE`]) cost a target up
/// to three times its own work.
pub const CLANG_COUNTER_COVERAGE: &str =
    "-fsanitize-coverage=inline-8bit-counters,trace-cmp,stack-depth";
/// The same for a harness that runs on Windows, but for the stack: a DLL that the
/// project's own build links would need the thread's word for it, which only the
/// driver has. The driver sees how deep the stack is at the comparisons.
pub const CLANG_WINDOWS_COVERAGE: &str = "-fsanitize-coverage=inline-8bit-counters,trace-cmp";
/// Clang's coverage for a harness that runs anywhere else.
pub const CLANG_GUARD_COVERAGE: &str = "-fsanitize-coverage=trace-pc-guard,trace-cmp";
/// The link option of an ELF harness built with [`CLANG_COUNTER_COVERAGE`]: what a
/// run reached is in the process's memory until the driver reads it, so the
/// driver sees the ends that run no destructor, and a library being unloaded.
pub const COUNTER_WRAP_LDFLAGS: &str = "-Wl,--wrap=_exit,--wrap=_Exit,--wrap=dlclose";

/// What a GCC or clang build with AddressSanitizer keeps for its reports: a
/// frame pointer in every function, and a frame for every call. ASan walks the
/// stack of an allocation by frame pointer, and without them it loses the
/// middle callers, so different leaks through one wrapper look the same.
pub const SANITIZED_FRAME_FLAGS: &[&str] =
    &["-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"];

/// Clang's flags for UBSan checks that end the program. bhf stops a run at the
/// first report, so nothing uses the way back from a check's handler, which
/// costs every check of the target an edge of its own (half the edges of a
/// parser) and the code to count it. `object-size` keeps the way back: bhf
/// runs an input that failed it once more with the check suppressed, and a
/// suppression only silences a check that can return.
pub const UBSAN_STOP_FLAGS: &[&str] = &[
    "-fno-sanitize-recover=undefined",
    "-fsanitize-recover=object-size",
];

static GUARD_COVERAGE_ONLY: AtomicBool = AtomicBool::new(false);

/// This process builds with a clang that has no `stack-depth` coverage (before
/// clang 6): from here on clang's flag is [`CLANG_GUARD_COVERAGE`] on Linux too.
pub fn use_guard_coverage() {
    GUARD_COVERAGE_ONLY.store(true, Ordering::Relaxed);
}

/// Whether [`use_guard_coverage`] was called.
pub fn guard_coverage_only() -> bool {
    GUARD_COVERAGE_ONLY.load(Ordering::Relaxed)
}

/// What a harness runs on, as far as clang's coverage for it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarnessSystem {
    Linux,
    Windows,
    Other,
}

impl HarnessSystem {
    /// What this process runs on.
    pub const HERE: Self = if cfg!(target_os = "linux") {
        Self::Linux
    } else if cfg!(windows) {
        Self::Windows
    } else {
        Self::Other
    };
}

impl CompilerFamily {
    /// The value the generated Makefiles test (`BHF_CC_FAMILY`/`BHF_CXX_FAMILY`).
    pub fn make_value(self) -> &'static str {
        match self {
            Self::Clang => "clang",
            Self::Gcc => "gcc",
            Self::Msvc => "msvc",
        }
    }

    /// Parse a [`Self::make_value`] spelling.
    pub fn from_make_value(value: &str) -> Option<Self> {
        match value.trim() {
            "clang" => Some(Self::Clang),
            "gcc" => Some(Self::Gcc),
            "msvc" => Some(Self::Msvc),
            _ => None,
        }
    }

    /// The SanitizerCoverage flag for a harness this family's compilers build
    /// here to run here, with the comparison hooks bhf's driver consumes.
    pub fn coverage_flag(self) -> &'static str {
        self.coverage_flag_on(HarnessSystem::HERE)
    }

    /// [`Self::coverage_flag`] for a harness that runs on `system`. GCC has only
    /// `trace-pc`, a call without a guard; MSVC implements the inline 8-bit
    /// counters.
    pub fn coverage_flag_on(self, system: HarnessSystem) -> &'static str {
        match self {
            Self::Clang if guard_coverage_only() => CLANG_GUARD_COVERAGE,
            Self::Clang => match system {
                HarnessSystem::Linux => CLANG_COUNTER_COVERAGE,
                HarnessSystem::Windows => CLANG_WINDOWS_COVERAGE,
                HarnessSystem::Other => CLANG_GUARD_COVERAGE,
            },
            Self::Gcc => "-fsanitize-coverage=trace-pc,trace-cmp",
            Self::Msvc => "-fsanitize-coverage=inline-8bit-counters,edge,trace-cmp,trace-div",
        }
    }

    /// The UBSan checks bhf subtracts from `-fsanitize=undefined`. GCC has no
    /// `function` check and rejects its name; MSVC has no UBSan at all.
    pub fn ubsan_subtraction(self) -> &'static str {
        match self {
            Self::Clang => "-fno-sanitize=function,vptr,alignment",
            Self::Gcc => "-fno-sanitize=alignment",
            Self::Msvc => "",
        }
    }

    /// The UBSan checks to subtract from a compile with both ASan and UBSan
    /// that must report a bounds error the way ASan does:
    /// [`Self::ubsan_subtraction`], and for GCC its `object-size` check too.
    /// GCC's check guards the same access as ASan's and fires first, so a
    /// heap or stack overflow ASan would report comes out as UBSan's
    /// insufficient-object-size error; clang's ASan reports it either way.
    /// The check is not redundant with ASan, though: through `alloc_size` it
    /// also sees memory ASan does not track (a pool allocator's chunks in a
    /// static arena), which goes unreported without it. bhf's GCC lanes keep
    /// it ([`Self::ubsan_subtraction`]); only a GCC rebuild of a finding
    /// another family recorded drops it, to replay what that build reported.
    pub fn asan_ubsan_subtraction(self) -> &'static str {
        match self {
            Self::Gcc => "-fno-sanitize=alignment,object-size",
            Self::Clang | Self::Msvc => self.ubsan_subtraction(),
        }
    }

    /// [`UBSAN_STOP_FLAGS`] for clang, unless `ubsan_options`, the operator's
    /// `UBSAN_OPTIONS`, name a suppression file, which silences only checks
    /// that can return. GCC counts an edge on both sides of a check either way.
    pub fn ubsan_stop_flags(self, ubsan_options: Option<&str>) -> &'static [&'static str] {
        let suppresses = ubsan_options.is_some_and(|options| options.contains("suppressions"));
        match self {
            Self::Clang if !suppresses => UBSAN_STOP_FLAGS,
            Self::Clang | Self::Gcc | Self::Msvc => &[],
        }
    }

    /// Whether this family has UndefinedBehaviorSanitizer.
    pub fn supports_ubsan(self) -> bool {
        !matches!(self, Self::Msvc)
    }
}

/// The words a sanitized GCC or clang compile ends with to turn glibc's
/// `_FORTIFY_SOURCE` off, whose own `*** buffer overflow detected ***` abort
/// would otherwise pre-empt AddressSanitizer's report of an overflowing
/// `strcpy`/`memcpy`. They go after every other flag of the compile.
///
/// The driver hands `-Wp,` words to the preprocessor after every `-D`/`-U`,
/// so a `-Wp,-D_FORTIFY_SOURCE=N` from the build flags (Fedora, RHEL and Arch
/// spell it so) beats any plain `-D`/`-U`: the override ends with the same
/// spelling. The plain `-U_FORTIFY_SOURCE` keeps GCC's own spec (Ubuntu's gcc
/// defines `_FORTIFY_SOURCE` whenever it optimizes) from adding its define,
/// which a `-Wp,` word does not. There is no plain `-D_FORTIFY_SOURCE=0`:
/// clang would warn that a project's later `-Wp,-D` redefines it, and a
/// `-Werror` build would fail on the warning.
pub const SANITIZED_NO_FORTIFY: &[&str] = &[
    "-U_FORTIFY_SOURCE",
    "-Wp,-U_FORTIFY_SOURCE",
    "-Wp,-D_FORTIFY_SOURCE=0",
];

/// A recognised compiler driver: its family and whether it is the C++ driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerDriver {
    pub family: CompilerFamily,
    pub cxx: bool,
}

/// The driver base name of `compiler` (a name or a path): `clang`, `clang++`,
/// `gcc`, `g++`, `cl` or `clang-cl` after the normalisation described in the
/// module docs, or `None` when the name is none of them.
pub fn driver_base_name(compiler: &str) -> Option<&'static str> {
    let trimmed = compiler.trim().trim_matches('"');
    let leaf = Path::new(trimmed)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(trimmed);
    let leaf = leaf.rsplit(['/', '\\']).next().unwrap_or(leaf);
    let mut lower = leaf.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix(".exe") {
        lower = stem.to_owned();
    }
    // `gcc-12`, `clang-18.1` -> drop a trailing all-numeric version component.
    let stem = match lower.rsplit_once('-') {
        Some((base, suffix))
            if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit() || c == '.') =>
        {
            base
        }
        _ => lower.as_str(),
    };
    // `clang-cl` is one driver name, not a `clang` triple prefix on `cl`.
    if stem == "clang-cl" || stem.ends_with("-clang-cl") {
        return Some("clang-cl");
    }
    // `aarch64-linux-gnu-gcc` -> the driver name is the last component.
    let base = stem.rsplit('-').next().unwrap_or(stem);
    match base {
        "clang" => Some("clang"),
        "clang++" => Some("clang++"),
        "gcc" => Some("gcc"),
        "g++" => Some("g++"),
        "cl" => Some("cl"),
        _ => None,
    }
}

/// The driver `compiler` names, by name alone.
pub fn driver_from_name(compiler: &str) -> Option<CompilerDriver> {
    Some(match driver_base_name(compiler)? {
        "clang" => CompilerDriver {
            family: CompilerFamily::Clang,
            cxx: false,
        },
        "clang++" => CompilerDriver {
            family: CompilerFamily::Clang,
            cxx: true,
        },
        "gcc" => CompilerDriver {
            family: CompilerFamily::Gcc,
            cxx: false,
        },
        // One driver for both languages; it picks C or C++ from the file name.
        "cl" | "clang-cl" => CompilerDriver {
            family: CompilerFamily::Msvc,
            cxx: false,
        },
        _ => CompilerDriver {
            family: CompilerFamily::Gcc,
            cxx: true,
        },
    })
}

/// The family `compiler` names, by name alone (`None` for an unrecognised name).
pub fn family_from_name(compiler: &str) -> Option<CompilerFamily> {
    driver_from_name(compiler).map(|driver| driver.family)
}

/// The C driver that pairs with a C++ driver: `clang++` -> `clang`,
/// `/opt/x/bin/aarch64-linux-gnu-g++-12` -> `/opt/x/bin/aarch64-linux-gnu-gcc-12`.
/// A name that is not a recognised C++ driver is returned unchanged when it is
/// a C driver, and as `cc` otherwise.
pub fn c_driver_for(cxx: &str) -> String {
    match driver_from_name(cxx) {
        Some(CompilerDriver { cxx: false, .. }) => cxx.to_owned(),
        Some(CompilerDriver { family, cxx: true }) => {
            let (from, to) = match family {
                CompilerFamily::Clang => ("clang++", "clang"),
                CompilerFamily::Gcc => ("g++", "gcc"),
                CompilerFamily::Msvc => return cxx.to_owned(),
            };
            // Replace the LAST occurrence: that is the driver component, after
            // any directory and triple prefix and before a version suffix.
            match cxx.rfind(from) {
                Some(at) => format!("{}{}{}", &cxx[..at], to, &cxx[at + from.len()..]),
                None => cxx.to_owned(),
            }
        }
        None => "cc".to_owned(),
    }
}

/// The C++ driver that pairs with a C driver: `clang` -> `clang++`,
/// `aarch64-linux-gnu-gcc` -> `aarch64-linux-gnu-g++`. A C++ driver is returned
/// unchanged, and an unrecognised name as `c++`.
pub fn cxx_driver_for(cc: &str) -> String {
    match driver_from_name(cc) {
        Some(CompilerDriver { cxx: true, .. }) => cc.to_owned(),
        Some(CompilerDriver { family, cxx: false }) => {
            let (from, to) = match family {
                CompilerFamily::Clang => ("clang", "clang++"),
                CompilerFamily::Gcc => ("gcc", "g++"),
                CompilerFamily::Msvc => return cc.to_owned(),
            };
            match cc.rfind(from) {
                Some(at) => format!("{}{}{}", &cc[..at], to, &cc[at + from.len()..]),
                None => cc.to_owned(),
            }
        }
        None => "c++".to_owned(),
    }
}

/// Parse the output of `<compiler> -dM -E -x c -` (the predefined macros) into
/// a family: `__clang__` means Clang (which also defines `__GNUC__`), a bare
/// `__GNUC__` means GCC, and a bare `_MSC_VER` means MSVC. `None` for anything
/// else, such as a compiler that could not run.
pub fn family_from_predefined_macros(macros: &str) -> Option<CompilerFamily> {
    let defines = |name: &str| {
        macros.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("#define") && words.next() == Some(name)
        })
    };
    if defines("__clang__") {
        Some(CompilerFamily::Clang)
    } else if defines("__GNUC__") {
        Some(CompilerFamily::Gcc)
    } else if defines("_MSC_VER") {
        Some(CompilerFamily::Msvc)
    } else {
        None
    }
}

/// The Makefile's own flags for a clang build (`variable`, up to the `?=`)
/// take their coverage from `BHF_CLANG_COVERAGE`, which is one of those bhf uses
/// for the archives it links.
#[cfg(test)]
pub(crate) fn assert_default_clang_coverage(makefile: &str, variable: &str) {
    for coverage in [
        CLANG_COUNTER_COVERAGE,
        CLANG_WINDOWS_COVERAGE,
        CLANG_GUARD_COVERAGE,
    ] {
        let line = format!("BHF_CLANG_COVERAGE := {coverage}");
        assert!(makefile.lines().any(|l| l == line), "{line}: {makefile}");
    }
    assert!(
        makefile
            .lines()
            .any(|line| line.starts_with(variable) && line.ends_with(" $(BHF_CLANG_COVERAGE)")),
        "{variable}: {makefile}"
    );
}

/// The link lines `make -n <goal>` prints for `<binary>` with some variables
/// set have the coverage of the platform they are for, and the link options
/// that go with it.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn assert_clang_coverage_of_links(link: impl Fn(&str, &str, &[(&str, &str)]) -> String) {
    let words = |line: &str, prefix: &str| -> Vec<String> {
        line.split_whitespace()
            .filter(|word| word.starts_with(prefix))
            .map(str::to_owned)
            .collect()
    };
    let wraps: Vec<String> = COUNTER_WRAP_LDFLAGS
        .trim_start_matches("-Wl,")
        .split(',')
        .chain(["--dynamic-list=bhf_exports.list"])
        .map(|option| format!("-Wl,{option}"))
        .collect();
    let coverage_and_wraps = |vars: &[(&str, &str)], binary: &str| {
        let line = link("main", binary, vars);
        let mut options = words(&line, "-Wl,--wrap");
        options.extend(words(&line, "-Wl,--dynamic-list"));
        (words(&line, "-fsanitize-coverage="), options)
    };
    let counters = (vec![CLANG_COUNTER_COVERAGE.to_owned()], wraps);
    let windows = (vec![CLANG_WINDOWS_COVERAGE.to_owned()], Vec::new());
    let guards = (vec![CLANG_GUARD_COVERAGE.to_owned()], Vec::new());
    let target = |triple: &str| format!("--sysroot=/opt/sdk --target={triple}");
    assert_eq!(coverage_and_wraps(&[], "main"), counters);
    let (linux, other) = (
        target("aarch64-linux-gnu"),
        target("x86_64-unknown-freebsd"),
    );
    let flags = "BHF_TOOLCHAIN_TARGET_FLAGS";
    assert_eq!(coverage_and_wraps(&[(flags, &linux)], "main"), counters);
    assert_eq!(coverage_and_wraps(&[(flags, &other)], "main"), guards);
    let on_windows = |triple: &str| {
        let flag = target(triple);
        coverage_and_wraps(&[("OS", "Windows_NT"), (flags, &flag)], "main.exe")
    };
    assert_eq!(
        coverage_and_wraps(&[("OS", "Windows_NT")], "main.exe"),
        windows
    );
    assert_eq!(on_windows("i686-pc-windows-msvc"), windows);
    assert_eq!(on_windows("aarch64-linux-gnu"), guards);
    assert_eq!(
        coverage_and_wraps(&[("BHF_CLANG_COVERAGE", CLANG_GUARD_COVERAGE)], "main"),
        guards
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the ASan-first subtraction turns gcc's object-size check off; the
    /// lanes' own subtraction keeps it.
    #[test]
    fn only_the_asan_first_subtraction_turns_gccs_object_size_check_off() {
        assert!(CompilerFamily::Gcc
            .asan_ubsan_subtraction()
            .contains("object-size"));
        assert!(!CompilerFamily::Gcc
            .ubsan_subtraction()
            .contains("object-size"));
        assert_eq!(
            CompilerFamily::Clang.asan_ubsan_subtraction(),
            CompilerFamily::Clang.ubsan_subtraction()
        );
        assert_eq!(CompilerFamily::Msvc.asan_ubsan_subtraction(), "");
    }

    /// clang's checks end the program, `object-size` aside, unless the operator
    /// silences some with a suppression file.
    #[test]
    fn ubsan_checks_return_only_for_a_suppression_file() {
        let clang = CompilerFamily::Clang;
        assert_eq!(clang.ubsan_stop_flags(None), UBSAN_STOP_FLAGS);
        assert_eq!(
            clang.ubsan_stop_flags(Some("halt_on_error=1")),
            UBSAN_STOP_FLAGS
        );
        assert!(clang
            .ubsan_stop_flags(Some("print_stacktrace=1:suppressions=/etc/u.supp"))
            .is_empty());
        for family in [CompilerFamily::Gcc, CompilerFamily::Msvc] {
            assert!(family.ubsan_stop_flags(None).is_empty(), "{family:?}");
        }
    }

    #[test]
    fn normalises_versions_triples_paths_and_exe_suffixes() {
        for (name, base) in [
            ("gcc", "gcc"),
            ("g++-12", "g++"),
            ("/usr/bin/aarch64-linux-gnu-gcc", "gcc"),
            ("/usr/bin/aarch64-linux-gnu-g++-13", "g++"),
            ("arm-linux-gnueabihf-gcc", "gcc"),
            ("x86_64-w64-mingw32-g++.exe", "g++"),
            ("clang-18", "clang"),
            ("clang++-18.1", "clang++"),
            ("C:\\LLVM\\bin\\clang.exe", "clang"),
            ("\"C:/Program Files/LLVM/bin/clang++.exe\"", "clang++"),
            ("GCC.EXE", "gcc"),
        ] {
            assert_eq!(driver_base_name(name), Some(base), "{name}");
        }
    }

    #[test]
    fn rejects_names_that_only_embed_a_driver_name() {
        for name in [
            "evilclang",
            "gccwrap",
            "cc",
            "c++",
            "tcc",
            "icx",
            "evilcl",
            "",
        ] {
            assert_eq!(driver_base_name(name), None, "{name}");
        }
    }

    #[test]
    fn a_cross_prefixed_gcc_is_the_gcc_family() {
        assert_eq!(
            family_from_name("/usr/bin/aarch64-linux-gnu-gcc"),
            Some(CompilerFamily::Gcc)
        );
        assert_eq!(
            driver_from_name("x86_64-w64-mingw32-g++.exe"),
            Some(CompilerDriver {
                family: CompilerFamily::Gcc,
                cxx: true
            })
        );
        assert_eq!(family_from_name("clang.exe"), Some(CompilerFamily::Clang));
    }

    #[test]
    fn pairs_a_cxx_driver_with_its_c_driver() {
        assert_eq!(c_driver_for("clang++"), "clang");
        assert_eq!(c_driver_for("g++"), "gcc");
        assert_eq!(
            c_driver_for("/opt/x/bin/aarch64-linux-gnu-g++-12"),
            "/opt/x/bin/aarch64-linux-gnu-gcc-12"
        );
        assert_eq!(c_driver_for("clang"), "clang");
        assert_eq!(c_driver_for("c++"), "cc");
        assert_eq!(cxx_driver_for("clang-18"), "clang++-18");
        assert_eq!(
            cxx_driver_for("/usr/bin/aarch64-linux-gnu-gcc"),
            "/usr/bin/aarch64-linux-gnu-g++"
        );
        assert_eq!(cxx_driver_for("g++"), "g++");
        assert_eq!(cxx_driver_for("cc"), "c++");
    }

    #[test]
    fn reads_the_family_from_predefined_macros() {
        let clang = "#define __GNUC__ 4\n#define __clang__ 1\n#define __x86_64__ 1\n";
        let gcc = "#define __GNUC__ 13\n#define __GNUC_MINOR__ 3\n";
        assert_eq!(
            family_from_predefined_macros(clang),
            Some(CompilerFamily::Clang)
        );
        assert_eq!(
            family_from_predefined_macros(gcc),
            Some(CompilerFamily::Gcc)
        );
        assert_eq!(family_from_predefined_macros(""), None);
        assert_eq!(
            family_from_predefined_macros("#define __clang_major__ 18\n"),
            None,
            "a prefix of the macro name is not the macro"
        );
    }

    #[test]
    fn flag_spellings_differ_by_family() {
        assert!(CompilerFamily::Gcc
            .coverage_flag()
            .contains("trace-pc,trace-cmp"));
        for (system, coverage) in [
            (HarnessSystem::Linux, CLANG_COUNTER_COVERAGE),
            (HarnessSystem::Windows, CLANG_WINDOWS_COVERAGE),
            (HarnessSystem::Other, CLANG_GUARD_COVERAGE),
        ] {
            assert_eq!(CompilerFamily::Clang.coverage_flag_on(system), coverage);
            assert_eq!(
                CompilerFamily::Gcc.coverage_flag_on(system),
                CompilerFamily::Gcc.coverage_flag()
            );
        }
        assert!(!CompilerFamily::Gcc.ubsan_subtraction().contains("function"));
        assert_eq!(
            CompilerFamily::from_make_value(CompilerFamily::Gcc.make_value()),
            Some(CompilerFamily::Gcc)
        );
    }

    #[test]
    fn msvc_drivers_are_recognised_with_or_without_exe_and_path() {
        for (name, base) in [
            ("cl", "cl"),
            ("cl.exe", "cl"),
            ("CL.EXE", "cl"),
            (
                "C:\\Program Files\\VS\\VC\\Tools\\MSVC\\14.44\\bin\\HostX64\\x64\\cl.exe",
                "cl",
            ),
            ("clang-cl", "clang-cl"),
            ("clang-cl.exe", "clang-cl"),
            ("C:/LLVM/bin/clang-cl.exe", "clang-cl"),
            ("clang-cl-19", "clang-cl"),
            ("bhf-cl.exe", "cl"),
        ] {
            assert_eq!(driver_base_name(name), Some(base), "{name}");
            assert_eq!(family_from_name(name), Some(CompilerFamily::Msvc), "{name}");
        }
        // One cl-style driver compiles both languages, so its C and C++ pair is
        // itself.
        assert_eq!(c_driver_for("cl.exe"), "cl.exe");
        assert_eq!(cxx_driver_for("cl"), "cl");
        assert_eq!(cxx_driver_for("clang-cl.exe"), "clang-cl.exe");
        assert_eq!(c_driver_for("clang-cl"), "clang-cl");
    }

    #[test]
    fn msvc_flags_use_inline_counters_and_never_name_ubsan_checks() {
        let coverage = CompilerFamily::Msvc.coverage_flag();
        for kind in ["inline-8bit-counters", "edge", "trace-cmp", "trace-div"] {
            assert!(coverage.contains(kind), "{coverage}");
        }
        assert!(!coverage.contains("trace-pc-guard"), "{coverage}");
        assert_eq!(CompilerFamily::Msvc.ubsan_subtraction(), "");
        assert!(!CompilerFamily::Msvc.supports_ubsan());
        assert!(CompilerFamily::Clang.supports_ubsan());
        assert_eq!(CompilerFamily::Msvc.make_value(), "msvc");
        assert_eq!(
            CompilerFamily::from_make_value("msvc"),
            Some(CompilerFamily::Msvc)
        );
    }

    #[test]
    fn msvc_is_read_from_predefined_macros_without_clang_or_gcc() {
        assert_eq!(
            family_from_predefined_macros("#define _MSC_VER 1944\n#define _WIN64 1\n"),
            Some(CompilerFamily::Msvc)
        );
        // clang-cl defines _MSC_VER too, and speaks the cl dialect.
        assert_eq!(
            family_from_predefined_macros("#define _MSC_VER 1944\n#define __clang__ 1\n"),
            Some(CompilerFamily::Clang)
        );
    }
    /// The fortify override wins over a project's or a platform's
    /// `_FORTIFY_SOURCE` in either spelling: `-D` (Debian's build flags) and
    /// `-Wp,-D` (Fedora's, RHEL's and Arch's), whose words the driver hands
    /// the preprocessor after every `-D`/`-U`. It also does so without a
    /// macro-redefinition warning, which a `-Werror` build would fail on.
    #[test]
    fn the_fortify_override_wins_over_either_spelling_without_a_warning() {
        for compiler in ["gcc", "clang"] {
            if std::process::Command::new(compiler)
                .arg("--version")
                .output()
                .is_err()
            {
                eprintln!("skip: {compiler} unavailable");
                continue;
            }
            for project in [
                &[][..],
                &["-D_FORTIFY_SOURCE=2"][..],
                &["-Wp,-D_FORTIFY_SOURCE=2"][..],
                &["-D_FORTIFY_SOURCE=2", "-Wp,-D_FORTIFY_SOURCE=3"][..],
            ] {
                let output = std::process::Command::new(compiler)
                    .args(["-O2", "-Werror"])
                    .args(project)
                    .args(SANITIZED_NO_FORTIFY)
                    .args(["-x", "c", "-dM", "-E", "-"])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(output.status.success(), "{compiler} {project:?}: {stderr}");
                let value = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .find_map(|line| line.strip_prefix("#define _FORTIFY_SOURCE "))
                    .map(str::to_owned);
                assert!(
                    value.is_none() || value.as_deref() == Some("0"),
                    "{compiler} {project:?}: _FORTIFY_SOURCE {value:?}"
                );
            }
        }
    }
}
