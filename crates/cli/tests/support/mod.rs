// SPDX-License-Identifier: Apache-2.0
// Shared test support: each test binary that `mod support;`-includes this uses a
// different subset, so unused-in-one-binary helpers are expected.
#![allow(dead_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Whether `BHF_REQUIRE_TOOLS=1` is set, as the nightly suite sets it: a test
/// that would skip for a missing tool fails instead.
pub fn tools_required() -> bool {
    std::env::var_os("BHF_REQUIRE_TOOLS").is_some_and(|value| value == "1")
}

/// `available`, the answer of a test's check for a tool it needs (`what`:
/// `clang`, `gnatmake`, ...). Every per-file tool helper returns through it,
/// so that under `BHF_REQUIRE_TOOLS=1` a missing tool panics here instead of
/// letting the test print its skip line and pass.
pub fn require_tool(available: bool, what: &str) -> bool {
    require_tool_with(available, what, tools_required())
}

/// [`require_tool`] with `required` given rather than read from the
/// environment.
pub fn require_tool_with(available: bool, what: &str, required: bool) -> bool {
    assert!(
        available || !required,
        "BHF_REQUIRE_TOOLS=1 and the test's tool `{what}` is not available"
    );
    available
}

/// The `tool` (`llvm-cov`, `llvm-symbolizer`, ...) that `compiler`, a clang,
/// finds for itself, beside it or on `PATH`, with its links resolved.
pub fn clang_tool(compiler: &str, tool: &str) -> Option<PathBuf> {
    let answer = Command::new(compiler)
        .arg(format!("-print-prog-name={tool}"))
        .output()
        .ok()?;
    let path = PathBuf::from(String::from_utf8_lossy(&answer.stdout).trim());
    path.is_absolute().then(|| path.canonicalize().ok())?
}

/// Whether `clang` and each of its `tools` are installed.
pub fn have_clang_with(tools: &[&str]) -> bool {
    let present = tools.iter().all(|tool| clang_tool("clang", tool).is_some());
    require_tool(present, &format!("clang with {}", tools.join(", ")))
}

/// Whether a capsule can be rebuilt here with its `build.sh`. A Windows without
/// Git's `usr\bin`, MSYS2 or w64devkit on `PATH` has no `sh`, and rebuilds
/// only what has a `build.ps1`.
pub fn have_posix_shell() -> bool {
    require_tool(which::which("sh").is_ok(), "sh")
}

/// rustup's `cargo` proxy (`$CARGO_HOME/bin/cargo`), which takes a
/// `+toolchain` argument, else `cargo` from PATH. Under `cargo test` on
/// Windows, rustup puts the running toolchain's own `bin` first on PATH, and
/// that cargo refuses `+nightly`.
pub fn rustup_cargo() -> PathBuf {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .map(|home| PathBuf::from(home).join(".cargo"))
        })
        .map(|home| {
            home.join("bin")
                .join(if cfg!(windows) { "cargo.exe" } else { "cargo" })
        })
        .filter(|cargo| cargo.is_file())
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

/// The `.bhf-build` a build probe of `bhf auto --work-dir work` wrote, in its
/// probe home under `work/probe/`: the probe builds outside the scanned tree.
/// Panics unless there is exactly one.
pub fn probe_dir_in(work: &Path) -> PathBuf {
    let homes: Vec<PathBuf> = fs::read_dir(work.join("probe"))
        .unwrap_or_else(|e| panic!("{}: {e}", work.join("probe").display()))
        .flatten()
        .map(|entry| entry.path().join(".bhf-build"))
        .filter(|dir| dir.is_dir())
        .collect();
    assert_eq!(homes.len(), 1, "{homes:?}");
    homes.into_iter().next().unwrap()
}

/// Serializes fuzz-bearing tests inside one test binary.
///
/// A test that asserts a planted bug is FOUND is budgeted in wall-clock seconds,
/// so how many executions it gets — and therefore whether it finds the bug —
/// depends on how much of the machine it has. `cargo test` runs a binary's tests
/// concurrently, so seven fuzz tests on a six-core box each got ~6 executions
/// where the same test alone gets ~32, and the planted OOB went unfound. The
/// assertion was right; the budget was being spent on contention. Hold this
/// guard around the fuzz run and the budget means what it says.
///
/// Recovers from poisoning: a panic in one fuzz test (which is how a failure
/// reports) must not turn every later test in the binary into a lock error.
pub fn fuzz_serial_guard() -> std::sync::MutexGuard<'static, ()> {
    static FUZZ_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    FUZZ_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Put clang's sanitizer runtime DLL directory first on `cmd`'s PATH, so a
/// binary a test built with `-fsanitize=address` starts on Windows, where
/// `bhf build` would stage the DLL next to it. Nothing changes elsewhere.
pub fn with_sanitizer_runtime(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    if let Some(runtime) = clang_sanitizer_runtime_dir() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let dirs = std::iter::once(runtime.clone()).chain(std::env::split_paths(&path));
        cmd.env(
            "PATH",
            std::env::join_paths(dirs).expect("PATH entries join"),
        );
    }
    cmd
}

/// `<clang resource dir>/lib/windows`, where clang keeps its sanitizer DLLs.
#[cfg(windows)]
fn clang_sanitizer_runtime_dir() -> Option<&'static PathBuf> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let output = Command::new("clang")
            .arg("-print-resource-dir")
            .output()
            .ok()?;
        let resource = String::from_utf8_lossy(&output.stdout);
        let dir = Path::new(resource.trim()).join("lib").join("windows");
        dir.is_dir().then_some(dir)
    })
    .as_ref()
}

/// The release bhf a heavy test runs: the prebuilt binary `$BHF_TEST_BIN`
/// names (the nightly builds it once, beside its runtrace shim), else
/// `cargo run --release` of this crate.
#[allow(dead_code)]
pub fn bhf_cargo_command() -> Command {
    bhf_command_with(std::env::var_os("BHF_TEST_BIN").map(PathBuf::from))
}

/// [`bhf_cargo_command`] for an explicit `test_bin`: with one, that binary
/// runs and cargo never does.
#[allow(dead_code)]
pub fn bhf_command_with(test_bin: Option<PathBuf>) -> Command {
    if let Some(bin) = test_bin {
        let mut cmd = Command::new(&bin);
        if let Some(shim) = prebuilt_shim(&bin) {
            cmd.env("BHF_RUNTRACE_SHIM", shim);
        }
        return cmd;
    }
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args(["run", "--manifest-path"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .args(["--release", "-q", "--"]);
    // `cargo run -p bhf` does NOT build the runtrace shim — cli has no
    // dependency on the `bhf_runtrace_shim` cdylib — so on a clean
    // checkout (e.g. CI) the release `libbhf_runtrace_shim.so` is absent,
    // the auto loop's shim locator finds nothing, runtrace silently disables,
    // and env-injection cascades never fire. Build the shim once and point
    // the locator at it via $BHF_RUNTRACE_SHIM (which it checks first).
    configure_runtrace_shim(&mut cmd);
    cmd
}

/// Ensure a command that launches bhf can find the runtrace shim from a
/// clean Cargo target directory. The CLI does not link the cdylib directly, so
/// Cargo does not guarantee that it is built beside `CARGO_BIN_EXE_bhf`.
pub fn configure_runtrace_shim(cmd: &mut Command) {
    if let Some(shim) = runtrace_shim_path() {
        cmd.env("BHF_RUNTRACE_SHIM", shim);
    }
}

/// Build the release runtrace-shim cdylib (the profile
/// `bhf_cargo_command` runs under) once per test binary and return its
/// path. Returns `None` if the build fails or the artifact is missing, in
/// which case callers fall back to bhf's own audit-disabled mode.
#[allow(dead_code)]
fn runtrace_shim_path() -> Option<PathBuf> {
    static SHIM: OnceLock<Option<PathBuf>> = OnceLock::new();
    SHIM.get_or_init(|| {
        // A prebuilt bhf comes with its shim: build nothing.
        if let Some(bin) = std::env::var_os("BHF_TEST_BIN") {
            return prebuilt_shim(Path::new(&bin));
        }
        let status = Command::new(env!("CARGO"))
            .args(["build", "--release", "-p", "bhf_runtrace_shim"])
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        let shim = target_dir().join("release/libbhf_runtrace_shim.so");
        shim.is_file().then_some(shim)
    })
    .clone()
}

/// The runtrace shim for the prebuilt bhf `bin`: `$BHF_RUNTRACE_SHIM` when it
/// names a file, else the one beside `bin`.
#[allow(dead_code)]
fn prebuilt_shim(bin: &Path) -> Option<PathBuf> {
    std::env::var_os("BHF_RUNTRACE_SHIM")
        .map(PathBuf::from)
        .filter(|shim| shim.is_file())
        .or_else(|| {
            let shim = bin.with_file_name("libbhf_runtrace_shim.so");
            shim.is_file().then_some(shim)
        })
}

/// Workspace target directory, honouring $CARGO_TARGET_DIR when set and
/// otherwise defaulting to `<workspace-root>/target`.
fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root above crates/cli")
        .join("target")
}

pub fn libfuzzer_toolchain_available(prefix: &str) -> bool {
    libfuzzer_toolchain_available_with("clang", prefix)
}

pub fn libfuzzer_toolchain_available_with(compiler: &str, prefix: &str) -> bool {
    // Removed when the probe returns.
    let Ok(scratch) = tempfile::Builder::new()
        .prefix(&format!("bhf-{prefix}-toolchain-probe-"))
        .tempdir()
    else {
        return false;
    };
    let dir = scratch.path();
    let src = dir.join("p.c");
    if fs::write(
        &src,
        // `extern "C"` when a C++ driver (clang++) compiles it as C++: a
        // mangled name would leave libFuzzer's main without its entry point.
        "#ifdef __cplusplus\nextern \"C\"\n#endif\n\
         int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n){return (int)n;}\n",
    )
    .is_err()
    {
        return false;
    }
    let bin = dir.join("p");
    let mut cmd = Command::new(compiler);
    cmd.args(libfuzzer_probe_args(
        &bin,
        &src,
        libstdcxx_search_path().as_deref(),
    ));

    cmd.output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

pub fn libfuzzer_probe_args(bin: &Path, src: &Path, libstdcxx_dir: Option<&Path>) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("-O1"),
        OsString::from("-g"),
        OsString::from("-fsanitize=fuzzer,address,undefined"),
        OsString::from("-o"),
        bin.as_os_str().to_os_string(),
        src.as_os_str().to_os_string(),
    ];
    if let Some(dir) = libstdcxx_dir {
        args.push(OsString::from(format!("-L{}", dir.display())));
    }
    args
}

fn libstdcxx_search_path() -> Option<PathBuf> {
    libstdcxx_search_path_from_dirs(
        [
            "/usr/lib/gcc/x86_64-linux-gnu/13",
            "/usr/lib/gcc/x86_64-linux-gnu/14",
            "/usr/lib/gcc/x86_64-linux-gnu/12",
            "/usr/lib/gcc/aarch64-linux-gnu/13",
            "/usr/lib/gcc/aarch64-linux-gnu/14",
            "/usr/lib/gcc/aarch64-linux-gnu/12",
        ]
        .into_iter()
        .map(Path::new),
    )
}

pub fn libstdcxx_search_path_from_dirs<I, P>(dirs: I) -> Option<PathBuf>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    dirs.into_iter()
        .map(|dir| dir.as_ref().to_path_buf())
        .find(|dir| dir.join("libstdc++.so").is_file())
}

/// Whether `compiler` can compile a C++ translation unit that pulls the standard
/// headers — the capability a bhf builtin-engine C++ harness needs. Mirrors
/// `crates/cli/src/build.rs::detect_libstdcxx_include_flags`: some hosts (a mixed
/// gcc-13/14 layout, where clang++ picks gcc-14's prefix but the libstdc++
/// headers are under `/usr/include/c++/13`) need an explicit `-isystem` for
/// `<cstddef>` to resolve. Unlike `libfuzzer_toolchain_available*`, this does NOT
/// require the `-fsanitize=fuzzer` runtime (the builtin harness builds with ASan
/// and trace-pc-guard, no libFuzzer), so it is the correct guard for
/// builtin-engine C++ integration tests.
pub fn cpp_stdlib_toolchain_available(compiler: &str) -> bool {
    // Removed when the probe returns.
    let Ok(scratch) = tempfile::Builder::new()
        .prefix("bhf-cpp-stdlib-probe-")
        .tempdir()
    else {
        return false;
    };
    let dir = scratch.path();
    let src = dir.join("p.cpp");
    fs::write(&src, "#include <cstddef>\n#include <cstdlib>\nint d;\n").is_ok()
        && cxx_compiles_std_headers(compiler, &src)
}

fn cxx_compiles_std_headers(compiler: &str, src: &Path) -> bool {
    // Bare first; then retry with each candidate libstdc++ include set, exactly
    // as bhf's build path does.
    let mut attempts: Vec<Vec<OsString>> = vec![Vec::new()];
    for ver in ["13", "14", "12"] {
        let flags: Vec<OsString> = [
            format!("/usr/include/c++/{ver}"),
            format!("/usr/include/x86_64-linux-gnu/c++/{ver}"),
            format!("/usr/include/aarch64-linux-gnu/c++/{ver}"),
        ]
        .into_iter()
        .filter(|base| Path::new(base).is_dir())
        .flat_map(|base| [OsString::from("-isystem"), OsString::from(base)])
        .collect();
        if !flags.is_empty() {
            attempts.push(flags);
        }
    }
    attempts.into_iter().any(|extra| {
        Command::new(compiler)
            .args(["-std=gnu++20", "-fsyntax-only"])
            .args(&extra)
            .arg(src)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// The block id the Ruby, Perl and PHP coverage agents give a line: FNV-1a
/// (32 bits) over the file's path and the line's low two bytes, folded to the
/// map's 16 bits. What the agents' tests check the agents against.
pub fn line_block_fnv32(path: &str, line: u32) -> usize {
    let mut hash: u32 = 0x811c_9dc5;
    let line_bytes = [(line & 0xff) as u8, ((line >> 8) & 0xff) as u8];
    for byte in path.bytes().chain(line_bytes) {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    (hash & 0xffff) as usize
}

/// The edge map of one input's line events, in order: each line an edge from
/// the line before it (`(prev ^ block)`, `prev = block >> 1`, from 0), a count
/// that stays at 255.
pub fn edge_map_of_lines(blocks: impl IntoIterator<Item = usize>) -> Vec<u8> {
    let mut map = vec![0u8; 1 << 16];
    let mut prev = 0usize;
    for block in blocks {
        let index = (prev ^ block) & 0xffff;
        map[index] = map[index].saturating_add(1);
        prev = block >> 1;
    }
    map
}

/// The indexes at which two coverage maps differ, the first few of them.
pub fn map_differences(recorded: &[u8], expected: &[u8]) -> Vec<(usize, u8, u8)> {
    assert_eq!(recorded.len(), expected.len(), "the maps' sizes");
    recorded
        .iter()
        .zip(expected)
        .enumerate()
        .filter(|(_, (got, want))| got != want)
        .map(|(index, (got, want))| (index, *got, *want))
        .take(8)
        .collect()
}

/// A covered-line sidecar's lines, as a sorted set.
pub fn covered_lines(path: &Path) -> std::collections::BTreeSet<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A target for [`build_driver_harness`] that a run gets into byte by byte:
/// each further one of `path` is a new edge, and `path!` an overflow.
pub const PATH_TARGET: &str = r#"#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static volatile unsigned reached;
int bhf_run_one(const uint8_t *data, size_t size) {
    if (size > 0 && data[0] == 'p') { reached = 1;
        if (size > 1 && data[1] == 'a') { reached = 2;
            if (size > 2 && data[2] == 't') { reached = 3;
                if (size > 3 && data[3] == 'h') { reached = 4;
                    if (size > 4 && data[4] == '!') {
                        volatile char *heap = malloc(4);
                        heap[size] = 1;
                        free((void *)heap);
                    }
                }
            }
        }
    }
    return 0;
}
"#;

/// A target for [`build_driver_harness`] that lets inputs in which start with
/// `gate`, by a hash that no mutation comes to. The ninth byte is then compared
/// with `K`, which one mutation solves.
pub fn behind_a_hash(gate: &[u8; 8]) -> String {
    let hash = gate.iter().fold(2_166_136_261_u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(16_777_619)
    });
    format!(
        "#include <stddef.h>\n#include <stdint.h>\n\
         static volatile unsigned reached;\n\
         int bhf_run_one(const uint8_t *data, size_t size) {{\n\
             if (size < 9) return 0;\n\
             uint32_t hash = 2166136261u;\n\
             for (int i = 0; i < 8; i++) hash = (hash ^ data[i]) * 16777619u;\n\
             if (hash != {hash}u) return 0;\n\
             reached = 1;\n\
             if (data[8] == 'K') reached = 2;\n\
             return 0;\n\
         }}\n"
    )
}

/// Build the C file `target`, which defines `bhf_run_one`, with bhf's driver,
/// ASan and coverage as the harness `id` of `work`. False when there is no
/// clang.
pub fn build_driver_harness(work: &Path, id: &str, target: &str) -> bool {
    let present = Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !require_tool(present, "clang") {
        eprintln!("skipping: clang unavailable");
        return false;
    }
    let dir = work.join("harnesses").join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("target.c"), target).unwrap();
    let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c_runtime/bhf_driver.c");
    let built = Command::new("clang")
        .current_dir(&dir)
        .args(["-O1", "-g", "-fsanitize=address"])
        .arg("-fsanitize-coverage=trace-pc-guard,trace-cmp")
        .args(["-o", "main", "target.c"])
        .arg(&driver)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    true
}

/// The inputs in the saved queue of harness `id` in `work`, sorted.
pub fn saved_queue(work: &Path, id: &str) -> Vec<Vec<u8>> {
    let mut inputs: Vec<Vec<u8>> = fs::read_dir(work.join("corpus").join(id).join("queue"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| fs::read(entry.path()).unwrap())
        .collect();
    inputs.sort();
    inputs
}

/// Leave `inputs` as a run of harness `id` in `work` does that kept them and
/// ended before it could check them in a fresh process.
pub fn leave_unchecked(work: &Path, id: &str, inputs: &[&[u8]]) {
    let dir = work.join("corpus").join(id).join("unchecked");
    fs::create_dir_all(&dir).unwrap();
    for (n, input) in inputs.iter().enumerate() {
        fs::write(dir.join(format!("{n}.bin")), input).unwrap();
    }
}
