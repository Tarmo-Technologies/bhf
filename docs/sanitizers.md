<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sanitizers

C and C++ harnesses are built with AddressSanitizer and UndefinedBehaviorSanitizer. After fuzzing, `bhf auto` runs the saved inputs again under MemorySanitizer and ThreadSanitizer. You get all of this without an option.

Use `--sanitizers` when you want something else:

| You want | Run |
|---|---|
| Memory errors, undefined behavior and leaks, then uninitialized reads and data races | the default |
| C++ type confusion and wrong indirect calls too | `bhf auto src/ --sanitizers cfi` |
| Blocking calls in interrupt handlers and RTOS tasks too | `bhf auto src/ --sanitizers realtime` |
| To fuzz under MemorySanitizer or ThreadSanitizer all the time | `bhf auto src/ --sanitizers msan`, or `tsan`, as a campaign of its own |
| No false reports from shared memory, custom allocators or partly instrumented RTOS code | [Tune AddressSanitizer](#tune-a-sanitizer) first, then try `--sanitizers none` |

`--sanitizers` changes C and C++ harnesses only. Rust, COBOL and Fortran harnesses always use AddressSanitizer on Linux. The other languages report crashes through their own exceptions and runtime errors.

## Values of `--sanitizers`

Separate values with commas.

| Value | Sanitizer | Combines with |
|---|---|---|
| `asan` | AddressSanitizer, with leak detection on Linux | `ubsan`, `lsan` |
| `ubsan` | UndefinedBehaviorSanitizer | `asan`, `lsan`, `hwasan` |
| `lsan` | LeakSanitizer alone | `asan`, `ubsan` |
| `msan` | MemorySanitizer | `cfi`, `realtime` |
| `tsan` | ThreadSanitizer | `cfi`, `realtime` |
| `hwasan` | HWAddressSanitizer, AArch64 hosts only | `ubsan` |
| `cfi`, `realtime` | Replays after fuzzing, `bhf auto` only | everything |
| `none` | Coverage only. bhf sees crashes and hangs, nothing subtler. | `cfi`, `realtime` |

If you name a sanitizer for the fuzzed build, such as `asan,ubsan`, the MemorySanitizer and ThreadSanitizer replays are off. `cfi` and `realtime` on their own keep them.

`hwasan` finds the same bugs as `asan` with less memory. It needs Linux 5.4 or later.

## Where each one works

| Host | While fuzzing | Replays after fuzzing |
|---|---|---|
| Linux | all of the above | MemorySanitizer, ThreadSanitizer, and `cfi` and `realtime` if you ask |
| Windows, clang | `asan`, `ubsan` | none |
| Windows, `cl` or `clang-cl` | `asan` | none |
| Cross-compiled harness under qemu-user or Wine | none | none |

GCC has no MemorySanitizer. If your `CC` or `CXX` cannot build or start what you ask for with `--sanitizers`, bhf uses clang instead and says so.

## The replays after fuzzing

Each replay builds the harness again with its own sanitizer and runs the saved corpus through it. An input runs for at most `--timeout` or 30 seconds, whichever is less. A harness's replay stops after its `--per-target-time`.

A harness that cannot be built this way is named in the output, and the bug class counts as not checked for it. That happens when the harness needs a prebuilt library, since the library lacks the sanitizer. Supply its source with `--extra-source` to avoid it.

A finding from the MemorySanitizer, ThreadSanitizer or CFI replay is marked `lab_only` when the harness has stubs for missing functions. A stub fills no buffers and takes no locks, so the report may come from the stub.

### Uninitialized reads

The MemorySanitizer replay reports reads of memory that was never written (BHF-212). C works with clang alone.

C++ also needs a libc++ that was built with MemorySanitizer. The [full container image](docker.md) has one. Elsewhere, build it from the LLVM release that matches your clang:

```sh
cmake -G Ninja -S llvm-project/runtimes -B msan-build \
  -DLLVM_ENABLE_RUNTIMES='libcxx;libcxxabi' -DLLVM_USE_SANITIZER=MemoryWithOrigins \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/opt/msan-libcxx
ninja -C msan-build install-cxx install-cxxabi
export BHF_MSAN_LIBCXX=/opt/msan-libcxx
```

Without `BHF_MSAN_LIBCXX`, bhf skips C++ harnesses and lists uninitialized reads as not observed in C++.

### Data races

The ThreadSanitizer replay reports data races (BHF-556). It covers C only, and it finds a race only if the target starts threads while it handles one input.

An input that runs clean is run a second time, because ThreadSanitizer can miss a race. The output also counts races it could not place in the source. Install `llvm-symbolizer` to locate them.

### Type confusion

`--sanitizers cfi` reports a cast to the wrong class, a virtual call on an object of another type, and a call through a function pointer of the wrong type (BHF-221). The default build does not check for these.

It needs clang and a linker that supports LTO: lld, or binutils with LLVM's gold plugin.

### Blocking calls in real-time code

`--sanitizers realtime` reports an allocation, a lock, a sleep or a system call in code that must not block (BHF-232). It needs clang 20 or later.

`--nonblocking` names the functions to check. You can repeat it.

| Value | Checks |
|---|---|
| `entry-points` (default) | Interrupt handlers (`*_Handler`, `*IRQHandler`, `*_isr`, `isr_*`, `*_irq_handler`) and task bodies of FreeRTOS, ThreadX and Zephyr |
| `all` | Every target |
| a function name | That target |

A task body is a `void` function with `task` or `thread` in its name and the parameters that the RTOS passes to one.

## Tune a sanitizer

Set the sanitizer's own options in the environment. bhf passes them on.

```sh
ASAN_OPTIONS=detect_container_overflow=0:suppressions=$PWD/asan.supp \
LSAN_OPTIONS=suppressions=$PWD/lsan.supp \
bhf auto path/to/src
```

These `ASAN_OPTIONS` remove common false reports in RTOS code and in code that is only partly instrumented:

| Key | When |
|---|---|
| `verify_asan_link_order=0` | Vendor libraries are not built with AddressSanitizer |
| `detect_container_overflow=0` | Instrumented and other code share C++ containers |
| `detect_odr_violation=0` | A large firmware build has duplicate symbols |
| `detect_stack_use_after_return=0` | The code switches stacks itself. See [Fibers](#annotate-stack-switches). |
| `detect_leaks=0` | You do not want leak findings. Works only without `--sanitizers`. |
| `allocator_may_return_null=1` | The code handles a failed `malloc`, and you do not want a report for a huge one |
| `suppressions=FILE` | You want to silence one known report |

bhf always sets `abort_on_error`, `halt_on_error`, `handle_abort` and `symbolize` itself. Your values for those have no effect.

For UndefinedBehaviorSanitizer, set `UBSAN_OPTIONS=suppressions=$PWD/ubsan.supp` before the run, not only before a replay. bhf builds the checks so that they can be suppressed only when the variable is set at build time.

## How a report becomes a finding

bhf reads the sanitizer's report and gives the crash a rule. The common ones:

| Report | Rule |
|---|---|
| Heap or global buffer overflow, `use-after-poison` | BHF-201 |
| Use after free | BHF-202 |
| Stack buffer overflow | BHF-203 |
| Double free, invalid free, mismatched `new` and `free` | BHF-204 |
| Integer overflow | BHF-205 |
| NULL pointer dereference | BHF-206 |
| Unbounded recursion | BHF-207 |
| Memory leak | BHF-208 |
| Out of memory, or an allocation that is too big | BHF-209 |
| `abort()`, or a fatal signal without a better description | BHF-210 |
| Use of a stack variable after its scope or function ended | BHF-211 |
| Invalid shift | BHF-215 |
| Array index out of bounds | BHF-220 |
| Division by zero | BHF-222 |
| Access through a wild pointer | BHF-223 |
| Access larger than the object, mostly with gcc | BHF-227 |
| Hang | BHF-230 |
| Uncaught C++ exception | BHF-231 |

`bhf rules show BHF-201` prints the description, the CWE and the severity of a rule. `bhf rules list` prints them all.

Crashes with the same root cause become one finding per harness, however many inputs trigger them. The same bug reached from several harnesses forms one group in the results. The raw report is `sanitizer.log` in the finding's directory. [Results](results.md) describes the other files and fields.

Some endings need a closer look:

- A call of `exit()` is never a finding. The target has rejected the input.
- A failed `assert` is a BHF-415 finding in `bhf auto` on Linux. In `bhf fuzz` it counts as a rejected input, unless you pass `--runtime-oracles on`.
- An `abort()` without an assertion message is a finding. So is a failed check of a hardened C++ standard library, and a message from the C library such as `free(): invalid pointer`.
- A misaligned access is not reported. Many parsers read unaligned on purpose, so bhf leaves that check out.

If the target closes stderr or sends it to `/dev/null`, the report is lost. All its crashes then become one BHF-210 finding without a stack. Leave stderr open in the harness.

### Crashes that take more than one input

A persistent process runs many inputs, so an input can crash it because of what earlier inputs left behind. bhf does not count such a crash as a finding. On Linux it looks for the shortest sequence that repeats it, saves it in `bhf_work/fuzz_runs/<harness>-stateful/<id>/`, and prints the command to run it:

```text
bhf fuzz: note: heap-use-after-free (BHF-202) takes 3 inputs in one process, so it is no finding: bhf_work/harnesses/H-1/main bhf_work/fuzz_runs/H-1-stateful/8f1c0a63d2b7e954/*.bin runs them
```

Read `report.txt` in that directory. The bug is in the target if a program could make the same calls in that order. Otherwise the harness needs to reset the target's state for each input.

## Hangs and timeouts

An input that runs longer than `--timeout` (10 seconds by default) is killed and run again with twice the time. If it hangs again, it is a BHF-230 finding. Its stack shows where the target was looping.

Lower the limit for a fast parser. It makes hangs cheaper to find:

```sh
bhf auto path/to/src --timeout 500ms
```

A target that hangs often is waited for less long after the first few hangs. `hangs` in `bhf_work/fuzz_runs/<harness>-latest.json` has the counts: `confirmed` hung twice, `cleared` was only slow, and `not_rerun` was not tried a second time.

`bhf replay` prints `MISMATCH` for a hang finding, because nothing crashed. The hang is confirmed when the `exit` line says `timed out`.

To find inputs that are too slow rather than endless, set a limit with `--deadline`, for example `--deadline 50ms`. An input that exceeds it in two of three more runs is a BHF-555 finding.

An input that takes more memory than `--rss-limit-mb` is a BHF-209 finding.

## Custom allocators

AddressSanitizer knows only `malloc` and its relatives. If your code hands out pieces of a static array, an overflow from one piece into the next goes unseen. Three calls fix that:

```c
#include "bhf_asan.h"

static unsigned char pool[4096];

void allocator_init(void) {
    bhf_asan_pool_init(pool, sizeof pool);    /* the whole pool is off limits */
}

void *my_alloc(size_t n) {
    void *p = bump_from(pool, n);
    bhf_asan_on_alloc(p, n);                  /* these n bytes may be used */
    return p;
}

void my_free(void *p, size_t n) {
    bhf_asan_on_free(p, n);                   /* optional: finds uses after free */
}
```

An overflow is then reported as `use-after-poison` (BHF-201). Align the pieces to 8 bytes, or small overflows are missed.

The header is on the include path of every harness bhf builds. Copy it from `c_runtime/` if your own build needs it too. Without AddressSanitizer the calls do nothing.

## Annotate stack switches

Code that switches stacks itself, such as a cooperative RTOS scheduler or `swapcontext`, can cause false `stack-use-after-return` reports. The quick fix is `ASAN_OPTIONS=detect_stack_use_after_return=0`.

To keep the check, tell AddressSanitizer about each switch:

```c
#include "bhf_asan_fiber.h"

bhf_fiber_t main_fiber = {0};
bhf_fiber_t co_fiber = BHF_FIBER_INIT(co_stack, sizeof co_stack);

/* in main, around the switch to the coroutine */
bhf_fiber_before_switch(&main_fiber, &co_fiber);
swapcontext(&main_uc, &co_uc);
bhf_fiber_after_switch(&main_fiber, &co_fiber);

/* in the coroutine: first at its start, then before it switches back */
bhf_fiber_after_switch(&co_fiber, &main_fiber);
/* ... */
bhf_fiber_before_switch(&co_fiber, &main_fiber);
swapcontext(&co_uc, &main_uc);
```

Pass `NULL` as the first argument of `bhf_fiber_before_switch` when the coroutine ends for good.

## What a run could not see

No finding does not mean no bug if nothing was looking. The report `bhf_work/auto/run.md` has a section "Bug classes this run could not observe". It lists each class that no sanitizer of this run detects, and the option that would.

It also says when a replay failed to build or ran out of time for some targets. `summary.unobservable_classes` in `run.json` has the same list.

## When a sanitizer does not start

These problems come from the host, not from your code.

- "Not fuzzed (sanitizer runtime cannot start on this host)" in the summary: the runtime died before `main`, often GCC's ThreadSanitizer or a library loaded in the wrong order. Build with clang.
- `FATAL: ThreadSanitizer: unexpected memory mapping` or `MemorySanitizer can not mmap the shadow memory`: the kernel randomizes addresses more than the runtime supports. bhf starts these harnesses without randomization. You see the message only when you run one by hand. Use `setarch -R ./main_tsan input`.
- AddressSanitizer of clang 14 to 16 can die before `main` on hosts with `vm.mmap_rnd_bits=32`. bhf starts such harnesses without address randomization, and runs the input again where a container refuses that.
- `LeakSanitizer could not look for leaks`: leak detection needs `ptrace`. Start the container with `--cap-add=SYS_PTRACE`.
