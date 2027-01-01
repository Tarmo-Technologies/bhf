<!-- SPDX-License-Identifier: Apache-2.0 -->

# bhf for libFuzzer users

To run a harness with `LLVMFuzzerTestOneInput` that you already have, see [your own harness](custom-harness.md). This page lists the bhf options that do what the libFuzzer options do. They belong to `bhf fuzz` unless the table says `auto`.

| libFuzzer | bhf | Notes |
|---|---|---|
| `-max_total_time=N` | `--time 30s`, `auto --per-target-time N` | |
| `-runs=N` | `--iterations N` | `bhf fuzz` stops after 256 runs when you give neither this nor `--time` |
| `-max_len=N` | `--max-len N` | Default 4096, or the longest seed up to 1 MiB |
| `-len_control=N` | `--len-control N` | Default 100; `0` turns it off |
| `-timeout=N` | `--timeout 10s` | Default 10 s. An input that hangs again at twice the time is a finding (BHF-230) |
| `-rss_limit_mb=N` | `--rss-limit-mb N` | Default a quarter of the memory, between 512 and 8192 MiB; `0` turns it off |
| `-jobs`, `-workers`, `-fork` | `--workers N`, `auto --workers-per-target N` | The workers share their corpus while they run |
| `-dict=FILE` | `--dict FILE` | The same file format. bhf also takes words from the source |
| corpus directory | `--seed-input`, `--seed-file`, `auto --seed-dir` | |
| `-merge=1` | `bhf corpus minimize --harness` | Keeps the inputs that add coverage. `bhf corpus merge` only drops duplicates |
| `-minimize_crash=1` | `bhf minimize` | |
| `-use_value_profile=1` | on by default | See below |
| `-detect_leaks=1` | on by default | Runs as part of AddressSanitizer |
| `-print_final_stats=1` | `--print-final-stats` | |
| stop at the first crash | `auto --per-target-finding-count 1` | By default bhf goes on and collects more |

## Coverage

For C, C++ and Rust, bhf keeps an input when it reaches a new edge, runs one a different number of times, or goes deeper into the stack than any input before it. `auto --comparison-progress` also keeps an input that matches one more byte of a longer comparison.

The other languages use edges only. [Instrumentation](internals/instrumentation.md) explains each one.

## Comparisons

libFuzzer's value profile rewards an input that gets closer to what the program compares it with. bhf instead records both sides of each comparison and puts the expected value into the input, as AFL++ does with CMPLOG. That gets past magic numbers, keywords and lengths, often in one step.

It does not help where the program first transforms the input, for example with a checksum. For C and C++, `auto --symcc` can solve some of those with [SymCC](https://github.com/eurecom-s3/symcc), if you install it.
