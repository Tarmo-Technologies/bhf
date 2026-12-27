<!-- SPDX-License-Identifier: Apache-2.0 -->

# Instrumentation

Each of bhf's sixteen fuzzing lanes gets coverage feedback from a mechanism suited to its language:

| Lanes | Coverage mechanism |
|---|---|
| Ada | source probe events plus compiler `trace-pc` edge coverage |
| C, C++, Rust | compiler SanitizerCoverage edge and compare feedback |
| Java | bhf's ASM bytecode agent |
| Python, Perl, Ruby, Lua | interpreter tracing into the shared edge map |
| Go | the Go compiler's counters and comparison calls for a fuzzer (`-gcflags=-d=libfuzzer`, as `go test -fuzz` builds), else `go build -cover` block sets, else black-box |
| COBOL, Fortran | the C fork-server path with compiler edge and compare coverage |
| C# | SharpFuzz IL instrumentation bridged into bhf's map |
| JavaScript, TypeScript | counters put into the source as Node loads it, with V8 precise block coverage as the fallback |
| PHP | `pcov` line coverage when available, with a black-box fallback |

Only the Ada lane rewrites the target source for bhf probe events, and only the JavaScript lane for coverage, in memory. Every available coverage channel feeds the built-in engine's corpus decisions. A lane whose instrumenter is unavailable uses the fallback described in its section below, and reports no coverage it did not measure.

## Ada source instrumentation

bhf rewrites Ada source so the fuzz harness can report testcase boundaries, breadcrumbs, exception-handler transitions and result classes.

### Event model

The generated harness starts each testcase, feeds the decoded inputs to the target subprogram, and records the path through selected source spans. A top-level catch in the harness records unhandled exceptions. Explicit swallowed-exception signals are kept as findings when the target handles an error without reporting it to the runner.

### Ada probe backends

The instrumented API is the same for every probe backend:

- `host_file` writes events to a host-visible event stream.
- `memory_buffer` stores events in an exported ring buffer.
- `semihosting` calls a target-provided write hook.
- `stub` keeps the result status without trace output.

The generated instrumentation therefore does not depend on the runner chosen for a target.

### Edge coverage

An Ada harness is also compiled with `-fsanitize-coverage=trace-pc` against the AdaFuzz `__sanitizer_cov_trace_pc` runtime (`ada_runtime/adafuzz_cov.c`). GNAT/GCC has neither of the C/C++ lane's edge counters, so the Ada lane uses the parameterless `trace-pc` variant, and an edge is named by its address relative to the program, which is the same in every process. It feeds the same edge bitmap the engine uses for corpus guidance, and a bounded persisted corpus. Ada coverage is edge presence only; the hit-count-bucket and comparison-progress channels below belong to the C, C++ and Rust lanes. A target whose toolchain rejects `trace-pc`, or that is built uninstrumented, falls back to event-log and signature feedback.

## C/C++ coverage instrumentation

C/C++ harnesses are instrumented at compile time, not by source rewriting. On Linux the generated Makefile compiles the target with clang's `-fsanitize-coverage=inline-8bit-counters,trace-cmp,stack-depth`, on Windows without `stack-depth` (the driver sees at the comparisons how deep the stack is), and the harness carries bhf's own SanitizerCoverage runtime; no LLVM, libFuzzer or sanitizer-fuzzer runtime is linked. The target then counts its own edges in memory, one increment each, and the driver adds the counters to the maps below after every input. A harness for another platform, or one built by a clang older than 6, is compiled with `trace-pc-guard,trace-cmp` and calls the driver for every edge instead; GCC has neither, so its harnesses use `trace-pc,trace-cmp`. The runtime exposes four coverage-feedback channels, each a separate `MAP_SHARED` region the engine reads once per execution:

- **Edge presence**: one byte per instrumented edge in a cumulative map (`BHF_COV_SHM`), set when an input reaches the edge; the engine counts the set bytes to detect new edges.
- **Hit-count buckets**: a parallel byte map (`BHF_COV_CNT_SHM`) saturating-increments each edge's per-execution hit count, bucketed AFL-style (`1, 2, 3, 4-7, 8-15, …`), so a deeper loop or recursion counts as new coverage even on known edges.
- **Comparison progress** (opt-in): a per-site byte map (`BHF_CMP_PROGRESS_SHM`) records the longest leading-byte prefix an input matched at each compare site. This laf-intel-style gradient rewards getting one more byte of a multi-byte gate right. Enable it with `bhf auto --comparison-progress`; it is inert when the variable is unset.
- **Stack depth**: an 8-byte word (`BHF_STACK_DEPTH_SHM`) holds the deepest stack the execution reached, measured from the frame of the call into the target. An input that recursed a quarter deeper than every input before it is kept even when it ran no new edge, and the repeat-token mutator doubles the longest run of a nesting opener (`[`, `{`, `(`, `<`) in it. Hit-count buckets stop growing at 128 hits; this channel does not, so an unbounded recursion reaches the end of the stack and is reported as a BHF-207 stack overflow. `BHF_DISABLE_STACK_DEPTH=1` turns it off.

The two edge maps are 64 KiB each. A harness with more edges than that gets larger ones, so that two edges do not share a byte: bhf reads the number of edges from the harness binary and passes the size, a power of two up to 16 MiB, in `BHF_COV_MAP_BYTES`.

Counters are only in the process's memory until the driver reads them, so the driver also reads them when a run does not come back: when the target exits, calls `_exit`, aborts, takes a fatal signal or is stopped by a sanitizer, and before a shared library is unloaded. (On Linux the harness is linked with `-Wl,--wrap` for `_exit`, `_Exit` and `dlclose` for that, which holds for the calls in the harness and in what is linked into it. When a shared library makes the call, what the input reached is lost for `_exit`, and what it reached in the library that is unloaded for `dlclose`. On Windows the loader tells the driver of a DLL that it unloads.) A run killed from outside, such as a hang, leaves no edges of its last input, nor does one that ends on Windows by `TerminateProcess()` or by a fast fail other than that of `abort()`, such as a failed `/GS` check. A counter holds 8 bits, so an edge that ran an exact multiple of 256 times in one input reads as one that did not run, as in libFuzzer.

The driver also writes the number of edges it has numbered to a word (`BHF_COV_EXTENT_SHM`). Edge `n` is byte `n` of the edge and hit-count maps, so after an execution the engine reads and clears the part of each map those edges index, not all of it. It looks at the rest every few executions, and reads the maps whole from then on if anything there changed (something other than the driver writes them). A build instrumented with `trace-pc` hashes its edges over the whole map and says so; the launcher of an interpreted target is not given the word.

The word is two 32-bit values. The second holds flags, and bit 0 says the harness writes no hit-count map: the Java agent and the Go harness runtime keep their counts in the edge map's own bytes, set the bit (with all ones in the first value, since they hash their edges over the whole map), and the engine then neither clears nor reads a hit-count map for each input. It still looks at that map every few executions, and reads it from then on if a count ever appears there.

Most inputs show nothing the engine has not seen. The driver of a harness that counts its edges in memory tells such an input by itself: the engine keeps the hit-count classes it has seen of each edge in a file it shares with the driver (`BHF_COV_SEEN_SHM`), and when an input's counters have no class that is missing there, and its stack was not deeper than any before, the driver clears them, leaves the maps as they are and says so in the file's first word. The engine then has neither to read the maps nor to clear them. An input that shows something new, left memory allocated or ended its process has all its edges in the maps, as the engine needs them for what it does next, and so has every run the engine asks the counts of. A harness built by an older bhf says nothing, and its maps are read after every input.

Nor does the engine then wait for the answer to one input before it makes the next. On Linux and Windows it makes several children of its queue ahead, puts them in the same file, and has the persistent process run them one after another until one shows something new, keeps memory, leaves an event in the log of the [runtime oracles](sink-oracles.md), ends the process or overruns `--timeout`, or until 5 ms are over. All there is to know of those before it is that they ran. The one the process stopped at is looked at like any other input, and then the rest run. What an input shows changes what the engine makes next, so it makes only as many ahead as have shown nothing since the last one that did, and at most 64, of 256 KiB together. When an input joins the queue, the children made at random before it that have not run yet are dropped for new ones, since the children of a new entry find the most. Each is held to `--timeout` by itself. `--rss-limit-mb` is for the process they run in: its size is looked at every 20 to 25 ms, and when a round is over if the process was not forked but started, as always on Windows. Above the limit the process is ended, and the input it ran last runs once more by itself, which shows whether that is the one that takes so much. A run of a fixed number of `--iterations` with the same `--rng-seed` stays the same. For a small target this saves most of what an execution costs beside the target's own work. A pass that has to look at something after each input runs them one at a time: one with `--differential-harness`, an extension's stages, `--deadline` or `--comparison-progress`, and one with runtime oracles whose harness was built by a version of bhf from before it could stop at an event. So does every pass when `BHF_RUN_AHEAD=0` is set. In `fuzz_runs/<harness>-latest.json`, `execution.run_ahead` is how many of the pass's `executions` ran in such a round, and `execution.run_again` how many runs the persistent process made beside them: of an input it keeps, to record its comparisons and to see that it does the same each time, of one that kept memory, and of one that shows whether the process [still does what a new one does](sanitizers.md#the-process-the-loop-runs-inputs-in).

The same `trace-cmp` callbacks also feed RedQueen/cmplog input-to-state operand capture and value-profile dictionary mining. See [libFuzzer feature parity](libfuzzer-parity.md) for how these map to libFuzzer options.

The engine asks for an input's comparisons once, in a run of its own after the input joined the queue. In every other run a callback would find nothing to do and return, and a target can make thousands of such calls for one input. On Linux (x86-64 and AArch64) the driver therefore takes the calls out of the harness's code in memory once it is about to run inputs, and puts them back for a run that is recorded. The binary on disk is not changed. A process with a second thread keeps its calls, because code that another thread may be running cannot be changed safely, and so does a run with `--comparison-progress` or with comparison evidence, which want every comparison.

### Comparison evidence

The callbacks and the sanitizer's `__sanitizer_weak_hook_{memcmp,strcmp,...}` hooks also record comparison evidence for one finding. When `BHF_CMP_EVIDENCE` names a file, the driver writes every comparison of the run to it: integer compares and switch cases, `memcmp`/`bcmp` and the `str*cmp` family, with both operands, whether they were equal, and the call site. Unlike the cmplog ring, it keeps satisfied comparisons and zero operands. Comparisons the harness makes before it enters the target (its own decoding of the input) are discarded when it calls `bhf_target_enter`, so they cannot use up the 8192 records a run keeps. Calls from outside the executable are left out.

Under AddressSanitizer the `memcmp`/`bcmp` interceptor reports a position inside itself as the call site. For buffer and string comparisons the driver therefore also records the return addresses of the four frames above that position (glibc's `backtrace()`; record format version 2). When the evidence is read, the first of those frames that is not in the sanitizer runtime is the comparison's site. The gate then names the target's call line, a `memcmp` in harness code is left out like any harness comparison, and a call whose caller is in a shared library is dropped. When no frame resolves, the gate says its site is not attributable (sanitizer interceptor) instead of naming the interceptor's address. bhf sets the variable only for the replays that record a finding's evidence; a fuzz campaign never sets it, so each callback costs one pointer test.

## Rust coverage instrumentation

Rust harnesses are instrumented by the compiler, not by source rewriting. The target crate and harness are built as a `staticlib` with `cargo +nightly`, under `RUSTFLAGS` that arm SanitizerCoverage (`-Cpasses=sancov-module`; on Linux `-Cllvm-args=-sanitizer-coverage-inline-8bit-counters` and `-Cllvm-args=-sanitizer-coverage-stack-depth`, on Windows the first of them, elsewhere `-Cllvm-args=-sanitizer-coverage-trace-pc-guard`; `-Cllvm-args=-sanitizer-coverage-trace-compares`), ASan (`-Zsanitizer=address`) and `-Clto=off`. The harness crate builds at `opt-level = 1`, where rustc otherwise runs ThinLTO across each crate's codegen units; with edge coverage and ASan both on, that pass can leave a dependency's generic instances (core's sort for the dependency's own types, for example) undefined when the staticlib is linked, so bhf turns it off. The resulting `.a` is linked with `clang` against the shared C fork-server driver, which is compiled with `-fsanitize=address` and a clang harness's coverage flags, and carries the same SanitizerCoverage runtime as the C/C++ lane. A Rust harness therefore has the same coverage-feedback channels as a C/C++ one, and feeds the same RedQueen/cmplog operand capture and value-profile mining.

## Java instrumentation (ASM bytecode agent)

Java harnesses are instrumented by bhf's own JVM bytecode coverage agent, which does for the JVM what SanitizerCoverage does for native code. The harness runs under `java -javaagent:bhf-jvm-agent.jar ...`, and the agent instruments the target's classes at load time. It inserts a stack-neutral probe (`LDC <blockId>; INVOKESTATIC Coverage.recordEdge(I)V`) at method entry and at the start of each basic block. The probe records AFL-style edges (block transitions, `idx = prev ^ block`) into the file-backed `BHF_COV_SHM` map, with a per-edge byte counter that saturates at 255. The built-in engine reads that map as it reads a C or Rust SanitizerCoverage binary's, so Java targets get the same coverage-guided passes. The Java lane uses this single edge map.

## Python instrumentation (interpreter tracer)

The Python lane instruments the CPython interpreter at run time, not the source or a compiler. The generated driver runs under a persistent CPython held open by the framed fork-server protocol. Coverage is collected by `sys.monitoring` (Python 3.12 and later) or a `sys.settrace` fallback, and written into the same file-backed `BHF_COV_SHM` map the engine reads for every other lane. With `sys.monitoring` that is each line that ran and each way a branch went, also those within a line; the interpreter stops reporting a line once it ran and a branch once it went both ways, so most code that ran before runs at its own speed (some 12 µs an input for a small parser, against 85 µs with an event for every line). A branch that has gone one way only is reported every time it is passed: a loop over 4 KiB with a check that never fires takes some 800 µs, against 90 without coverage. `sys.settrace` reports every line, and what is written is the edge from the line before it. The LD_PRELOAD runtrace shim is loaded into the interpreter and records from target entry on, so the lane reports the shim's sink findings (an input-controlled path reaching `open`, a command reaching a shell) beside exceptions. Python uses this single edge map.

The lane has RedQueen's operands too (Python 3.8 and later). When the engine asks for the comparisons of an input, once after it joined the queue, the driver runs the input a second time with other code in the target's functions, compiled from the same source with every operand passed through a function that notes it: those of `==`, `!=`, `<`, `<=`, `>`, `>=` and `in`, the arguments of `startswith`, `endswith`, `find`, `index` and their siblings, the keys that a `dict` is asked for, and the values in the patterns of `match`. The operators, the order of evaluation and the line numbers stay those of the source, what the second run raises or reaches is left out, and after it the functions have their own code again, so no other input pays for it. An input that takes longer than 20 ms is not run again, and a file over 256 KiB keeps its own code. What a function behind `functools.lru_cache` or another cache compares is not seen, as the second run has its answer from the cache. A magic value, a keyword or a number that a target compares with its input is so found in seconds, also one that the source computes and no literal spells. `BHF_DISABLE_REDQUEEN=1` turns this off.

## Perl instrumentation (interpreter tracer)

Perl harnesses are also instrumented at the interpreter level. The harness runs under `perl -d:BhfCov`, whose `DB::DB` hook records per-statement edge coverage into the shared `BHF_COV_SHM` map. The `perl -d` debugger path makes this one of the slowest of the tracer lanes, beside Lua's debug hook. As with Python, the runtrace shim is loaded into `perl` from target entry on, so the lane has the shim's sink oracles. Perl uses this single edge map.

## Go instrumentation

Go harnesses are compiled. The generated `main` imports the target package through a module `replace`, decodes the input by Go type, and is built with `go build` into a native framed fork-server binary that turns panics into findings. The runtrace shim runs natively for this lane.

The packages of the target's module, those of the modules it uses and the parsers of the standard library (`encoding/…`, for example) are compiled with `-gcflags=-d=libfuzzer`, which `go test -fuzz` uses too: the compiler gives each edge an 8-bit counter and calls the runtime before each comparison. The harness reads the counters from its own memory, needs neither cgo nor a C compiler, and speaks the protocol of the C driver: hit counts, several inputs in one round, no answer to read for an input that shows nothing new, and the operands of comparisons (integers, strings, `strings.EqualFold`) when the engine asks for them, which it then puts into inputs. The harness's own code has no counters. If that makes more than 262,144 edges, only the packages of the target's module have them.

When a module does not build so, or has no counters then, the harness is built with `go build -cover -covermode=atomic`. After each input it reads the executed-block set with `runtime/coverage.WriteCounters` and folds stable block ids into `BHF_COV_SHM`. Counter values are ignored, so one execution maps to one edge set. If that build fails too or the counter encoding is not recognized, bhf fuzzes the target in black-box mode rather than dropping it or reading invalid data as coverage. `coverage_instrumentation` in `run.json` says which it was: `go-counters`, `go-cover` or, for black-box mode, `edge-bitmap`.

The harness is a Go module of its own. It finds the modules that the target needs as the target's own build does: bhf gives it the `replace` directives of the target's `go.mod` and the modules of the workspace (`go.work`) that the target is part of. When a module is still not found and the target's module has a `vendor/` directory, the harness is built as a package of that module, through `go build -overlay`, so that nothing is written to the project. The native fuzz tests of a vendored module need its dependencies in the module cache.

## COBOL, Fortran, C#, JavaScript, Ruby, Lua and PHP

COBOL is translated by GnuCOBOL to C on the C driver path and gets edge coverage, CmpLog/RedQueen, and sanitizer and libcob runtime checks. Fortran compiles with gfortran ASan plus `trace-pc`/`trace-cmp` into the C fork-server path. See the [COBOL](cobol.md) and [Fortran](fortran.md) lane guides.

C# uses SharpFuzz to rewrite the target's IL, then bridges its 64 KiB edge bitmap into `BHF_COV_SHM` while one warm CLR serves framed inputs. In JavaScript and TypeScript the driver puts a counter into the target's source for each function and each way a branch goes, as Node loads it, and runs it in one warm Node process ([how](javascript.md#coverage)). RedQueen has its operands there from calls that are put around [what the source compares](javascript.md#comparisons). See the [C#](csharp.md) and [JavaScript/TypeScript](javascript.md) guides.

Ruby uses `TracePoint`, Lua uses `debug.sethook`, and PHP uses `pcov` when the extension is available; each feeds per-line or edge ids into the shared map from a persistent interpreter. PHP falls back to black-box execution when `pcov` is not available. These interpreter lanes do not use compiler SanitizerCoverage. As with Python and Perl, the runtrace shim is loaded into the interpreter from target entry on, so they have the shim's sink oracles.
