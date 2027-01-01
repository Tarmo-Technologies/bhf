<!-- SPDX-License-Identifier: Apache-2.0 -->

# Engine benchmarks

**Question:** with the same harness, how does bhf's own engine compare with AFL++, libFuzzer and honggfuzz?

**Result:** on real libraries it reached the most code in most runs. On tiny targets AFL++ gets to the crash first.

## Real libraries (2026-12-25)

| Experiment | bhf | AFL++ 4.09c | libFuzzer 18 |
|---|---|---|---|
| libpng, libyaml, re2 and SQLite, 600 s, two seeds each | most edges in all 8 runs | | |
| Six libraries, 30 s, three seeds each | highest median on 5 of 6 | | highest on zlib, 240 edges to bhf's 238 |
| 19 known Magma bugs that any engine triggered in 240 s | 17 | 14 | 8 |

These are few targets and few seeds on one machine. The [full record](https://github.com/Tarmo-Technologies/bhf/blob/0.7.1/docs/validation/2026-12-25-engine-speed-and-coverage.md) has every number.

## Small gated targets (2026-09-27)

Ten runs of 30 seconds for each engine and target, on one pinned core. The time is the median to the first confirmed crash.

| Target: the bug is behind | bhf | AFL++ |
|---|---:|---:|
| `magic_byte`: two fixed bytes and a length | 0.502 s | 0.234 s |
| `const_gate`: a 32-bit constant | 0.390 s | 0.163 s |
| `len_field`: a length field | 0.193 s | 0.167 s |
| `redqueen_int`: a number computed from the input length | none in 10 runs | 0.173 s |

AFL++, libFuzzer and honggfuzz crashed every target in every run. bhf missed `redqueen_int` because comparison tracing was not active in that run. After the fix, a run of bhf alone on 2026-09-28 crashed all four targets in all ten runs, `redqueen_int` in 0.426 s. The [report](../../benchmarks/engine-comparison/results/trade-study-report-20260927.md) has all four engines.

## How it is measured

- Every engine gets the same source, seed, time and CPU.
- One separate binary measures the coverage of all engines, and another confirms each crash. An engine's own count is not used.
- Executions per second are recorded for each engine, but each counts them in its own way, so they are not compared.

## Run it again

```sh
cargo build --release -p bhf
python3 -B benchmarks/engine-comparison/trade_study.py \
  --trials 10 --budget 30 \
  --afl-path <aflpp-checkout>/src --honggfuzz-dir <honggfuzz-build> \
  --output study.json
python3 -B benchmarks/engine-comparison/analyze_trade_study.py \
  --input study.json --output report.md
```

`benchmarks/engine-comparison/run.py` does a quick check with one target. The [methodology](../../benchmarks/engine-comparison/METHODOLOGY.md) describes the options, the file formats and how to add a real project.
