<!-- SPDX-License-Identifier: Apache-2.0 -->

# bhf and other fuzzers

**Question:** does bhf find what the usual fuzzer of a language finds, when nobody writes a harness for it?

**Result:** yes, on these four planted bugs. The other tools need 5 to 13 lines of harness per function and a project that builds. bhf needs neither.

| | bhf | libFuzzer | AFL++ | cargo-fuzz | Jazzer |
|---|---|---|---|---|---|
| Measured on | C, Rust, Java, Ada | C | C | Rust | Java |
| Harness lines to write | 0 | 6 | 13 | 5 | 5 |
| Functions per command | all it finds (185 in miniz) | 1 | 1 | 1 | 1 |
| Needs a working build | no | yes | yes | yes | yes |
| Found the bug | yes | yes | yes | yes | yes |

GNATfuzz, AdaCore's commercial fuzzer for Ada, needs a licence and was not measured. AFL++ can also fuzz Ada through its GCC plugin, with a harness written by hand.

## Time to the first crash

bhf's time starts at the source code and includes finding the function, writing the harness and building it. The time of the others starts with a finished harness, so the two are not directly comparable.

| Language | Bug is behind | bhf | Others |
|---|---|---:|---|
| C | a 32-bit magic number | 1.21 s | libFuzzer 0.49 s, AFL++ under 1 s |
| C | a length field | 1.21 s | libFuzzer 0.66 s, AFL++ under 1 s |
| C | a value computed from the input | 1.21 s | libFuzzer 0.64 s, AFL++ with CMPLOG under 1 s |
| Rust | a 32-bit magic number | 1.61 s | cargo-fuzz 0.98 s |
| Java | one byte | 2.62 s | Jazzer 1.85 s |
| Ada | one character | 1.41 s | none of them fuzzes Ada as set up here |

Once the harness exists, libFuzzer and AFL++ reach these bugs sooner. bhf saves the time before that.

## Limits

- The targets are small parsers with one planted bug each. They show that a fuzzer gets past a check, not how it does on a large program. The [engine benchmarks](engine-comparison.md) use real libraries.
- AFL++ ran with a CMPLOG binary and libFuzzer with `-use_value_profile=1`, the best documented settings for these checks. bhf ran with `--per-target-time` only.
- Every tool started from the same harmless 8-byte input, on 6 CPUs with 13 GB of RAM.
- `bhf auto --engine afl++` found the first of the three C bugs and missed the other two in the same time.

## Run it again

```sh
cargo build --workspace
BUDGET=15 bash benchmarks/run_c.sh
bash benchmarks/run_rust.sh
bash benchmarks/run_java.sh
bash benchmarks/run_ada.sh
```

You need clang 18, AFL++, cargo-fuzz 0.13 with a nightly Rust, Jazzer with JDK 17, GNAT and gprbuild. The results go to `benchmarks/results/*.tsv`.
