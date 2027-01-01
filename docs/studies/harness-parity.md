<!-- SPDX-License-Identifier: Apache-2.0 -->

# Generated harnesses and expert harnesses

**Question:** is a harness that bhf generates as good as one that an expert wrote for the same project?

**Result:** for C and C++ libraries, about as good. For large projects in other languages, the build is what stops bhf more often than the harness.

bhf could not see the projects' own fuzz drivers during these runs (`BHF_BLIND_EXPERT_HARNESSES=1`).

## 30 C and C++ projects

Every generated harness built and fuzzed.

| | Generated | Expert |
|---|---:|---:|
| Lines of the library covered, all projects | 50,340 | 48,742 |

In 19 of the 30 projects the expert harness reached no line that bhf missed. In all 30 together it reached 123 such lines. See the [analysis](../../benchmarks/harness-parity-20/ANALYSIS.md).

## 200 projects in sixteen languages

bhf reached and covered project code in 113 of the 200. That number combines the run of all 200 with reruns of the Go and C++ projects after two fixes.

For one project per language, bhf's choice was compared with an expert's. It covered the function the expert chose in all 16, and picked the same function by itself in 13. In the other three, COBOL, PHP and Rust, it picked another one that works too.

What stopped the rest:

- **The build.** Generated files, feature flags or a platform SDK that bhf did not have.
- **The framework.** Code that needs a browser, an editor, Android or Windows, or packages that were not installed.
- **Linked parameters.** Fortran routines that need several arrays with matching sizes.
- **Call sequences.** Interfaces that must be opened, fed, run and closed in order. bhf knows one such pattern, in Go.

The [project list, the harnesses and the scripts](../../benchmarks/harness-parity-200/README.md) are in the repository.
