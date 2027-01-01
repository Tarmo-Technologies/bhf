<!-- SPDX-License-Identifier: Apache-2.0 -->

# Instrumentation

Every harness writes its coverage into a shared map. The engine reads the map after an input and keeps the input if it shows something new. The languages differ only in how the map is filled:

| Language | Coverage | Code |
|---|---|---|
| C, C++ | SanitizerCoverage from the compiler | `c_runtime/bhf_driver.c` |
| Rust | The same, from nightly rustc | `crates/cli/src/auto/rust_build.rs` |
| COBOL, Fortran | The same, from GCC | `cobol_build.rs`, `fortran_build.rs` |
| Ada | `trace-pc` from GNAT, and events that bhf writes into the source | `ada_runtime/`, `crates/instrumenter` |
| Java | An agent that changes the bytecode as it is loaded | `java_runtime/` |
| Python | `sys.monitoring`, or `sys.settrace` before 3.12 | `python_runtime/bhf_cov.py` |
| Perl | A debugger module, `perl -d:BhfCov` | `perl_runtime/` |
| Go | The Go compiler's fuzzing counters, or `-cover` | `crates/cli/src/auto/go_runtime/` |
| C# | SharpFuzz | `csharp_runtime/` |
| JavaScript, TypeScript | Counters that are added to the source as Node loads it, or V8's block coverage | `js_runtime/` |
| Ruby, Lua | `TracePoint`, `debug.sethook` | `ruby_runtime/`, `lua_runtime/` |
| PHP | The `pcov` extension. Without it there is no coverage. | `php_runtime/` |

## See what a harness has

`coverage_instrumentation` in `bhf_work/auto/run.json` names what fills the map. `crates/cli/src/coverage_kind.rs` reads it from the binary:

| Value | Meaning |
|---|---|
| `sancov-inline-8bit-counters` | clang on Linux or Windows |
| `sancov-trace-pc-guard` | clang for another platform |
| `sancov-trace-pc` | GCC and GNAT |
| `go-counters`, `go-cover` | Go |
| `edge-bitmap` | bhf could not tell from the file, as with an interpreter |

## Shared memory

The engine creates a file for each channel and gives its path to the harness in an environment variable. `crates/cli/src/fuzz.rs` and `c_runtime/bhf_driver.c` must agree on the layouts. Other runtimes use some of the channels.

| Variable | Content |
|---|---|
| `BHF_COV_SHM` | One byte for each edge that was reached |
| `BHF_COV_CNT_SHM` | How often each edge ran, in the buckets 1, 2, 3, 4–7, 8–15 and so on |
| `BHF_COV_EXTENT_SHM` | How many edges the driver has numbered, so that the engine reads no more of the map than that |
| `BHF_COV_SEEN_SHM` | What the run has seen, so that the driver can tell by itself that an input is not new |
| `BHF_STACK_DEPTH_SHM` | The deepest stack of the input |
| `BHF_CMP_SHM` | Operands of comparisons |
| `BHF_VP_SHM` | Comparison operands for the dictionary |
| `BHF_CMP_PROGRESS_SHM` | The longest matching prefix at each comparison. Only with `bhf auto --comparison-progress`. |

The two edge maps have 64 KiB each. For a harness with more edges, bhf makes them larger, up to 16 MiB, and passes the size in `BHF_COV_MAP_BYTES`.

## C and C++

The Makefile of the harness picks the compiler flags:

| Compiler | `-fsanitize-coverage=` |
|---|---|
| clang, Linux | `inline-8bit-counters,trace-cmp,stack-depth` |
| clang, Windows | `inline-8bit-counters,trace-cmp` |
| clang, other targets | `trace-pc-guard,trace-cmp` |
| GCC | `trace-pc,trace-cmp` |

bhf brings its own runtime for these callbacks, and links no libFuzzer.

With inline counters the target counts edges in its own memory, and the driver adds them to the maps after each input. It also does so when the target exits, aborts, crashes or unloads a library. Coverage of an input is lost in these cases:

- The process is killed from outside, which is what happens after a hang.
- On Windows, the target ends with `TerminateProcess` or a fast fail other than `abort`.
- A library calls `_exit` through an address that it got from `dlsym`.
- An edge runs an exact multiple of 256 times. The counter is then zero again.

An input is kept for a new edge, for a new bucket of an edge, or for a stack that is a quarter deeper than any before. The last one lets a recursion grow until the stack overflows.

### Running inputs ahead

Most inputs show nothing new, and waiting for each answer costs more than a small target's own work. So the engine makes up to 64 inputs at once, and the driver runs them until one shows something new, crashes, keeps memory, or 5 ms have passed. `crates/cli/src/fuzz/ahead.rs` has the details.

Inputs run one at a time when something must be checked after each one, as with `--deadline`, `--differential-harness`, `--comparison-progress` and extensions.

### Comparisons

`trace-cmp` also reports the operands of each comparison. The engine asks for them once for each input that it keeps, and then writes the expected value into the input at the place where the other operand was found. This gets past magic numbers and keywords.

In all other runs the callbacks have nothing to do. On Linux, x86-64 and AArch64, the driver therefore removes the calls from the code in memory and puts them back when it needs them. It leaves them alone if the process has a second thread.

`BHF_CMP_EVIDENCE` names a file to which the driver writes every comparison of one run, with its call site. bhf sets it only for the replay that explains a finding.

## Ada

bhf changes a copy of the source in `bhf_work/src_instrumented/`. The added calls report where a testcase begins and ends, which statements ran, and which exceptions were raised, handled or swallowed. The last is how bhf finds a `when others => null` that hides an error.

The calls go through one package, `AdaFuzz.Probe`, and `--probe-backend` picks its body. [Cross-compilation](../cross-compilation.md) lists the backends.

Edges come from `-fsanitize-coverage=trace-pc` and `ada_runtime/adafuzz_cov.c`. If GNAT does not accept the flag, only the events guide the fuzzing. An Ada harness has no hit counts and no comparisons.

## Rust

The crate and the harness are built as a static library with nightly cargo, SanitizerCoverage and AddressSanitizer, and linked with the C driver. So a Rust harness has the same channels as a C one. Link-time optimization is off (`-Clto=off`), because with coverage and AddressSanitizer it can leave symbols undefined.

## Java

`bhf-jvm-agent.jar` adds a call at each method entry and basic block. The call counts the edge from the block before it, up to 255, in the edge map. There is no separate map of hit counts.

## Python

On Python 3.12 and newer, `sys.monitoring` reports lines and branches. The interpreter stops reporting a line that has run and a branch that went both ways, so code that is already covered runs at nearly full speed. Before 3.12, `sys.settrace` reports every line, which is slower.

For comparisons, the driver runs a kept input a second time with other code for the target's functions, which records the operands. It skips inputs that take more than 20 ms and source files over 256 KiB.

## Go

bhf builds the module, the modules it uses and the parsers of the standard library with `-gcflags=-d=libfuzzer`, as `go test -fuzz` does. This gives edges, hit counts and comparisons without cgo. With more than 262,144 edges, only the target's own module is counted.

If that build fails, bhf uses `go build -cover`, which gives only the blocks that ran. If that fails too, the target is fuzzed without coverage.

## Turn a part off

Use these variables to find out whether a part of the engine causes a problem:

| Variable | Turns off |
|---|---|
| `BHF_RUN_AHEAD=0` | Running inputs ahead |
| `BHF_DISABLE_REDQUEEN=1` | Recording comparisons |
| `BHF_DISABLE_STACK_DEPTH=1` | Keeping inputs for a deeper stack |
