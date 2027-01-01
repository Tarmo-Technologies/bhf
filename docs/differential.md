<!-- SPDX-License-Identifier: Apache-2.0 -->

# Differential fuzzing

Differential fuzzing finds wrong results that do not crash. bhf gives the same input to two builds of your code and reports inputs on which they disagree. Use it to compare two compilers, two optimization levels, two versions, or a rewrite with the original.

| You have | Use |
|---|---|
| A C or C++ source tree | [`bhf auto --differential`](#compare-two-compilers-on-a-whole-tree) |
| One harness that you can build twice | [`bhf fuzz --differential-harness`](#fuzz-two-builds-together) |
| Two programs, in any language, and a set of inputs | [`bhf differential`](#compare-two-programs-on-saved-inputs) |
| One program, and no second build | [`bhf differential` with transforms](#compare-a-program-with-itself) |

## Compare two compilers on a whole tree

```sh
bhf auto path/to/src --work-dir bhf_work --differential clang:gcc
```

After the normal run, bhf builds each C and C++ harness with both compilers and runs the saved inputs through both builds. An input on which the two exit or crash differently is a finding with rule `BHF-301`.

## Fuzz two builds together

This mode runs every new input through both builds while it fuzzes, so it finds differences that saved inputs miss.

Build the harness with bhf, then build it again with the other compiler. Here the harness is in C:

```sh
bhf build bhf_work --harness H-X
make -C bhf_work/harnesses/H-X diff DIFF_CC=gcc
bhf fuzz bhf_work --harness H-X --time 5m --differential-harness bhf_work/harnesses/H-X/main_diff
```

For a C++ harness, set `DIFF_CXX=g++` in place of `DIFF_CC`. To change the flags, set `DIFF_CFLAGS` or `DIFF_CXXFLAGS`. The second build can also be another version of your code, if it is linked with `c_runtime/bhf_driver.c` as a generated harness is.

bhf compares how each run ended: clean, rejected, crashed or hung. In a generated harness it also compares the number that the function returned. It does not compare structs or pointer values.

To compare anything else, such as decoded data, pass the bytes to `bhf_diff_observe` in your code:

```c
extern void bhf_diff_observe(const void *data, size_t len) __attribute__((weak));

if (bhf_diff_observe) bhf_diff_observe(out, out_len);
```

bhf runs each difference again in new processes and reports it only if it happens again. It counts a build that disagrees with itself as `nondeterministic` in the run summary and does not report it. Do not pass addresses, times or random values to `bhf_diff_observe`.

A run records at most 16 findings, one for each kind of difference.

This mode needs the built-in engine and one worker. It exits with `2` if you combine it with another `--engine`, `--workers`, several sanitizers, `--target-transport` or `--protocol-profile`. It exits with `3` if the harness is not linked with bhf's driver.

### Replay a finding

Both builds must still be where they were.

```sh
bhf replay --finding bhf_work/results/findings/<finding-id>
```

| Verdict | Exit code | Meaning |
|---|---|---|
| `MATCH` | `0` | The builds disagree as recorded |
| `MISMATCH` | `3` | They agree now, or disagree in another way |
| `UNVERIFIED` | `4` | The second build is gone |

## Compare two programs on saved inputs

```sh
bhf differential --harness-a ./parser-gcc --harness-b ./parser-clang --inputs path/to/corpus --work-dir bhf_work
```

bhf runs each program with the path of an input file as its first argument. It compares standard output and the exit code, and reports a difference as `BHF-301`. Each run may take 5 seconds; change that with `--timeout-secs`.

The command exits with `1` when it finds a difference. Findings go to `bhf_work/results/findings/F-DIFF-NNNN/`, with the input and the output of both sides.

For Ada, build the harness once with each compiler, for example two GNAT versions, and compare the two programs.

## Compare a program with itself

Without a second build, compare a program's result for an input with its result for a changed copy that should mean the same.

```sh
bhf differential --harness ./parser --metamorphic-transform append-newline,reorder-json-keys --inputs path/to/corpus --work-dir bhf_work
```

| Transform | Change to the input | What must stay the same |
|---|---|---|
| `append-newline` | Adds a newline at the end | Output and exit code |
| `trailing-whitespace` | Adds a space and a tab to each line | Output and exit code |
| `reorder-json-keys` | Reverses the members of each JSON object | Output and exit code |
| `utf8-bom` | Adds a UTF-8 byte order mark at the start | Exit code |

Choose only transforms that your format ignores. bhf skips an input that a transform does not apply to, and reports a broken relation as `BHF-307`.
