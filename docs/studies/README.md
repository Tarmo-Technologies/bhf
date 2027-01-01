<!-- SPDX-License-Identifier: Apache-2.0 -->

# Studies

Measurements of bhf. Each page gives the question, the result, its limits and the command that repeats it. They are records of the version and the date they name; the guides describe what bhf does now.

| Study | Result in one line |
|---|---|
| [Other fuzzers](comparison.md) | On four small planted bugs, bhf found what libFuzzer, AFL++, cargo-fuzz and Jazzer found, without a harness written by hand |
| [Engine benchmarks](engine-comparison.md) | With the same harness, bhf reached the most edges on four large libraries; AFL++ is faster on tiny targets |
| [Expert harnesses](harness-parity.md) | On 30 C and C++ projects, generated harnesses covered as many lines as the ones experts wrote |
| [500 projects](sweep-500.md) | bhf built and fuzzed 28% of the functions it tried, with no setup per project; the page says what stopped the rest |
| [Static analyzers](sast-comparison.md) | On 50 projects, fewer findings than the other tools, and nearly all of them about security |

The scripts and the raw results are in [`benchmarks/`](../../benchmarks/README.md).
