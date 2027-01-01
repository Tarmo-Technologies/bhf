<!-- SPDX-License-Identifier: Apache-2.0 -->

# 500 projects

**Question:** how much of a large amount of code can bhf fuzz if nobody prepares the projects?

**Result:** in July 2026 it found a million candidate functions in 438 projects, tried 3,493 of them in the time it had, and built and fuzzed 987, or 28%. Nobody wrote a harness, fixed a build or installed a package.

Several causes of failure in the table below have been fixed since, so a run today should do better. It has not been repeated in full.

## Method

- **Projects.** 500 repositories, taken by GitHub stars for each language, without fuzzing corpora, courses, forks, archived projects and anything over 400 MB. The list is in `benchmarks/campaign-2026-07-25/corpus.tsv`.
- **Time.** The same for every project, with no tuning.
- **Counting.** A function counts as fuzzed when its harness built and the function was called. A harness that only ran stubs does not count.
- **Left out.** 62 of the 500 gave no result, because the repository was mostly another language or ran out of time.

## Results

438 projects measured out of 500 pinned, 152,772,744 lines of code, 1,033,736 fuzzable targets discovered, with no harness written by hand.

`Projects` counts pinned repositories that produced a result row; `Measured` counts those that produced an `auto` run to roll up. `Rate` is fuzzed over attempted.

| Language | Projects | Measured | SLOC | Targets found | Attempted | Fuzzed | Rate | Findings |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Java | 38 | 37 | 8,580,880 | 258,290 | 237 | 42 | 18% | 2 |
| C | 59 | 51 | 56,922,324 | 205,601 | 404 | 95 | 24% | 56 |
| Rust | 40 | 40 | 10,958,714 | 139,262 | 236 | 56 | 24% | 10 |
| Go | 40 | 39 | 13,252,595 | 117,922 | 366 | 63 | 17% | 17 |
| C++ | 55 | 27 | 14,625,817 | 64,419 | 174 | 33 | 19% | 4 |
| Ada | 25 | 22 | 3,108,735 | 42,034 | 203 | 39 | 19% | 6 |
| Ruby | 22 | 21 | 4,376,372 | 40,810 | 201 | 55 | 27% | 0 |
| Perl | 20 | 14 | 2,238,429 | 40,161 | 124 | 68 | 55% | 1 |
| Python | 40 | 36 | 3,565,164 | 32,958 | 354 | 125 | 35% | 11 |
| Fortran | 20 | 19 | 12,808,458 | 24,996 | 124 | 37 | 30% | 159 |
| PHP | 22 | 21 | 4,685,622 | 24,842 | 206 | 109 | 53% | 0 |
| TypeScript | 25 | 25 | 5,159,766 | 12,624 | 210 | 55 | 26% | 2 |
| Lua | 20 | 19 | 3,005,378 | 10,733 | 173 | 54 | 31% | 1 |
| COBOL | 18 | 14 | 1,889,093 | 8,415 | 73 | 27 | 37% | 7 |
| C# | 25 | 25 | 6,002,013 | 5,887 | 180 | 22 | 12% | 4 |
| JavaScript | 30 | 28 | 1,593,384 | 4,782 | 228 | 107 | 47% | 10 |
| **All 16** | **499** | **438** | **152,772,744** | **1,033,736** | **3493** | **987** | **28.3%** | **290** |

One repository, `DeusData/codebase-memory-mcp`, contributes 37,987,460 of those lines (25% of the corpus) at roughly 46,000 lines per file: generated or amalgamated content rather than written code. Without it the corpus is 114,785,284 lines, which is the figure to reason about; it is left in because the corpus is star-ranked, not curated.

### Robustness

Across the 499 pinned projects and 2,439 surface invocations: **0 panics**, **15 timeouts**.

### What blocked the rest

| Targets | Language | Cause |
|---:|---|---|
| 176 | typescript | Cannot find module "X"); run "X" |
| 167 | python | ModuleNotFoundError: No module named "X" |
| 78 | c | C parameter "X" of type "X" has no byte-buffer decoder after struct sy |
| 76 | php | target "X" |
| 69 | java | Java target "X" parameter #N has an unsupported type "X" |
| 58 | go | unsupported Go parameter type "X" |
| 56 | javascript | Error [ERR_MODULE_NOT_FOUND]: Cannot find package "X" imported from /h |
| 53 | cpp | [cpp20] blocked_by_non_self_contained_header: "X" cannot be included b |
| 47 | rust | Rust parameter type "X" has no bhf-native byte decoder |
| 44 | javascript | Cannot find module "X"); run "X" |
| 37 | cpp | C++ parameter "X" of type "X" has no byte-buffer decoder (auto-harness |
| 31 | csharp | instance method "X" |

## Reading the blocker table

**Packages that were not installed** are the largest cause, in TypeScript, Python and JavaScript. Install a project's dependencies before you fuzz it. bhf lists what is missing in `auto/missing-deps.txt`.

**Parameters that bhf cannot build** come next. These are still open:

| Language | bhf cannot yet fuzz | Functions in this run |
|---|---|---:|
| C | Functions whose parameter is a struct that only another `.c` file defines | up to 86 |
| C++ | Members of a class with no constructor or factory that bhf can call | 30 |
| C++ | Parameters of template and library types | 33 |
| Ada | Units with a symbol that stays undefined after repair | 52 |
| Go | Parameters of types from other packages, such as a logger | up to 58 |
| Java | Parameters of project types that bhf cannot construct | 29 |
| C# | Methods of a class that bhf cannot construct | up to 26 |
| Rust | Parameters of project types that bhf cannot construct | 12 |

`--force` tries such functions with made-up values. It does not help with a missing package.

**Compiler and SDK versions** of the host stopped others, mainly in Go and C#.

## Defects it found in bhf

The run exposed about thirty defects in bhf, all fixed since. Among them: no Fortran program linked, parsing a very large project could end the run, and `--engine afl++` did not start. The [full list](https://github.com/Tarmo-Technologies/bhf/blob/0.7.1/docs/site/sweep-500.md#defects-the-sweep-found) and the [cause of each failure](https://github.com/Tarmo-Technologies/bhf/blob/0.7.1/docs/expected-gaps.md) are in the 0.7.1 documentation.

## Run it again

The scripts, the results and the steps are in [`benchmarks/campaign-2026-07-25/`](../../benchmarks/campaign-2026-07-25/README.md).
